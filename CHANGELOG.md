# Changelog

Протокол событий и управления — `proto 1` во всех версиях 1.x и 2.x: новые
поля, события и команды только добавляются.

## Unreleased

- Тест очереди воркера (`tests/test_wdq.c`) ждёт wake-датаграмму через
  `plat_poll`: на FreeBSD доставка loopback UDP асинхронна, и голый
  неблокирующий `recv` сразу после `wdq_push` не находил байт.
- Фаззер целей стратегий больше не требует обратного разбора от
  напечатанного текста с `]]`: квирк Geneva (значение триггера,
  заканчивающееся на `]`, теряет один `]` при каждом чтении —
  `[L7:host:]]]-|` печатается как `[L7:host:]]-|`, а второй разбор даёт
  пустой хост и отказ; `docs/STRATEGY.md`). Регрессионный тест
  `fuzz_trigger_bracket_quirk`.

## v2.0.6

- Префикс аргументов `-#имя` (zapret2 v1.0.9): отрицательная длина блоба
  в параметрах x-действий; экранирование `\-#`, `\#`, `\%` оставляет
  префикс буквальным (`docs/EXT.md`, X5a; `docs/PARITY.md`, H17).
- `--ext-workers` (X10a) на Windows: N воркеров на одном общем хэндле
  WinDivert, движок шардит пакеты по потокам (`engine_shard`: FNV-1a по
  4-tuple, симметричный Xor), переполнение очереди воркера — отправка
  пакета нетронутым и счётчик `overruns` (отклонение от ENOBUFS —
  `docs/PARITY.md`, A1). Очередь воркера — переносимый модуль `src/wdq.c`
  (юнит-тест push/pop/переполнения); кламп `--queue-maxlen` у воркера
  тот же, что у драйвера (32–16384). `test_threads` в `tests/test_engine.c`
  кросс-платформенный (loopback UDP-пары вместо пайпов); в smoke
  `tests/windows/smoke.ps1` — секция X10a (`--ext-workers 4`).
- `xwssizefixer` (X5b, `wssize_fixer` zapret2 v1.0.9): как `xwssize`
  (окно и масштаб до отсечки), затем окно пакетов растёт обратно на
  потерянный масштаб; отсечка по `forced_cutoff` или позиции `cutoff`
  (`docs/EXT.md`, X5b; `docs/PARITY.md`, G11a).
- Тюнер (`--ext-tune`, X11a): `standard_success_detector` zapret2
  v1.0.9 — успех и по HTTP-ответу сервера, когда имя хоста потока
  известно и не задан `no_http_redirect`, кроме 302/307 на чужой домен
  второго уровня или чужой IP-литерал (DPI-редирект) (`docs/EXT.md`,
  X11a; `docs/PARITY.md`, K4).
- Сверка паритета перенесена на zapret2 v1.0.9 (`docs/PARITY.md`):
  фильтр приложений winws2 (`--applist`, `--filter-applist*`,
  `--filter-app-status`) и режим `--interpreter` не переносятся и
  описаны отклонением (`docs/PARITY.md`, B10, M5; фильтр приложений —
  `docs/EXT.md`, X13c).

## v2.0.5

- Имя из кэша (`ipcache`) берётся, когда у потока ещё нет имени — и позже
  первого пакета: безымянный поток, для которого кэш узнал имя,
  переищет профиль на следующем пакете (замечание ревью L4; раньше имя
  из кэша не бралось после первого поиска профиля, и такой поток навсегда
  оставался без имени).
- Сборка mingw: `%zu` в прямых вызовах `printf`-семейства заменён на
  `%llu` с приведением к `unsigned long long` — старые mingw (13-win32)
  ошибочно отвергают `%zu` в `-Wformat`, рантайм при этом верен; CI
  собирал чисто и раньше. Касается `src/` и тестового харнесса
  (`tests/test.h` `CHECK_MEM`, `tests/test_strategy.c`, `tests/test_xact.c`);
  `tests/fuzz/zapret2_ref.c` — эталонная транслитерация кода zapret2,
  собирается только `l7_diff.sh` с отключёнными предупреждениями.
- CI: `actions/checkout@v4` → `@v7` — у v4 аннотация устаревания Node 20.

## v2.0.4

- Автосписок и кэш имён (`ipcache`) — поведение zapret2 v1.0.8:
  кешированное имя проверяется списками и запускает автосписок сразу;
  смена `Host`/SNI в потоке переискивает профиль и переводит наблюдение
  к новому имени; для ICMP и других IP-протоколов имя из кэша тоже
  проверяется (раньше кешированное имя проходило без проверки и не
  запускало автосписок).
- Ошибка ICMP (и другой IP-протокол) потока идёт с вердиктом его имени:
  имя, не прошедшее списки профиля, не получает дессинхронизации и для
  своих ошибок (раньше ошибка дессинхронизировалась стратегией профиля
  вопреки вердикту списков; negcheck ошибок ICMP из zapret2 v1.0.8).

## v2.0.3

- X6d: исправления `ctl reload` с `--ext-profile` (`docs/EXT.md`):
  сегмент `--new` командной строки больше не считается профилем набора
  (раньше `ctl reload` навсегда отказывал `the profiles changed (a name
  or their order): restart to apply` при запуске `geneva run --ext --new
  -s ... --ext-profile ...`); руки (`--ext-arm`) и настройка тюнера
  (`--ext-tune`) не меняются на лету, как и фильтры, — `ok:false` `its
  arms changed (--ext-arm, --ext-tune): restart to apply` с названием
  профиля: раньше профиль со стратегией молча умирал, а воркеры
  продолжали крутить прежние руки; `set_strategy` с `profile` не-строкой
  отказывает явно (`"profile" must be a string`), а не меняет тихо
  стратегию команды; `set_strategy` с `profile` и сразу `strategy` и
  `strategy_file` отказывает (`"strategy" and "strategy_file" together:
  pick one`) — раньше текст стратегии уходил в `fopen` как путь;
  копии стратегий воркерам ставятся только когда
  скопировались все (частичная неудача оставляла воркерам прежние
  стратегии, а новая утекала).
- `--import` копирует у шаблона и метку `--filter-mark` (как написано в
  `docs/EXT.md`; zapret2 v1.0.8 делает то же для `filter_mark`).
- Детект DPI-редиректа (неудача автосписка по ответу HTTP 302/307): порт в
  `host:порт` в `Location` больше не мешает сравнению, редирект на другой
  IP-адрес (когда запрошен IP) распознаётся, `[IPv6]:порт` сравнивается по
  литералу (как в zapret2 v1.0.8).
- `--hostlist-auto` требует conntrack: с `--ext-ctrack-disable` geneva
  отказывается стартовать (прежде автосписок молча не работал).
- Профиль без единого фильтра не в последнем месте делает недостижимыми
  профили после себя — при старте пишется предупреждение.
- `badsum` не может оставить нулевую чексумму UDP: нуль означает
  «чексуммы нет», и fake оставался бы валидным; выпавшее значение
  перекидывается (как в zapret2 v1.0.8).

## v2.0.2

- X6d: профили на ходу. `ctl set_strategy profile=ИМЯ strategy=...`
  (или `strategy_file=...`) меняет стратегию одного профиля, не трогая
  остальные: файл читается и разбирается, прежняя стратегия
  освобождается только после успеха, воркеры получают свою копию,
  событие `strategy` несёт `profile` и `profile_n`. `ctl reload`
  перечитывает файлы `--ext-profile` — при том же наборе профилей
  (имена и порядок) и с `ok:false`, если набор изменился: правила
  firewall следуют портам профилей; фильтры (порты, L3, L7, метка,
  SSID, IP-протоколы, автосписок) на лету не меняются по той же причине —
  `ok:false` с названием профиля, а стратегии и списки меняются.
  SIGHUP делает то же самое и для профилей. `ctl ext_status` показывает
  массив `profiles`. Без `profile` и без `--ext-profile` команды работают как
  прежде (`docs/EXT.md`, `docs/PROTOCOL.md`).

- Библиотека (`geneva library`) — лучшие стратегии, которые geneva_c нашла
  против блокировок в России (`country` `russia`, `test` `tls`, `quic`,
  `udp`; `rate` — фитнес `eval` − 300). Стратегии Китая, Индии и Казахстана
  из `library.py` Geneva убраны (отличие от Geneva: они 2019–2020 годов и в
  России не работают), лабораторные стратегии против `geneva censor`
  остались. Стратегии с x-действиями zapret2 выводит только
  `geneva library --ext`, в JSON у них `"ext": true`. Источник —
  `tools/library.json`, `tools/gen_library.py` собирает из него и из
  `LAB_STRATEGIES` Geneva `src/library_data.h`.

## v2.0.1

- `geneva evolve --ext` делает новые x-действия и меняет их параметры:
  значение, параметр больше или меньше, другое x-действие с тем же числом
  поддеревьев (`docs/EVOLVE.md`, «x-действия»). Раньше x-действия из
  начальной популяции только скрещивались. Делаются все действия, которые
  меняют то, что видит цензор (кроме журналов и обфускаторов), с каждым их
  ключом, по протоколу триггера дерева; на сервере (`--agent`) — и
  `xsynacksplit`, `xwsize`. Блобы — встроенные и из `--ext-blob`.
  `--disable-action x` — прежнее поведение, `--disable-action xfake,...`
  запрещает отдельные действия.

## v2.0.0

Расширения `--ext` (паритет с zapret2). Без
`--ext` поведение всех команд прежнее, протокол — тот же `proto 1`.
Что из zapret2 есть, с какими отличиями и что не переносится —
`docs/PARITY.md`.

- X0: ключ `--ext` у `run`, `check`, `apply`, `eval`, `evolve`, `fw`;
  опции `--ext-*` без `--ext` — ошибка 2. `--help` описывает расширения
  в отдельном разделе «Extensions (with --ext):» в конце; прежняя часть
  справки не изменилась (сборка `EXT=0` раздел не выводит). Сборка `make EXT=0` без
  `src/ext/` (тогда `--ext` — ошибка 2). Фича `ext` в `geneva version
  --json`. Golden-снимки вывода команд (`tests/golden/run.sh`) в CI для
  обеих сборок, бюджет размера `tools/ext_size.sh`.
- X1: контекст воркера в движке (`eng_worker`: счётчики, отложенные
  пакеты, таблица `--first`, состояние расширений) и единственная точка
  расширения `engine_opts.ext` (`NULL` без `--ext`). Поведение прежнее:
  один воркер, те же события и счётчики. Юнит-тесты ядра движка без
  захвата, ThreadSanitizer в CI.
- X2: лабораторные цензоры 12–20 (`geneva censor --ext`, `docs/CENSOR.md`):
  заморозка, полисер, RST по SNI, сборка ClientHello из двух сегментов,
  SNI в QUIC Initial, блокировка по IP, HTTP-редирект, «строгий» цензор
  (TTL, сумма, PAWS), только первые фрагменты. Свои AES-128/256-GCM,
  SHA-256, HMAC, HKDF; расшифровка QUIC Initial (v1, v2, драфты 29–32),
  SNI из ClientHello; проверены на векторах NIST/RFC и пакетах zapret2
  (`tests/data/zapret2/`, MIT). Сборка `make EXT_CRYPTO=0`. e2e
  `tests/e2e/censors_x.sh` и CI-стенд с официальным nfqws2 v1.0.6.
  `--help` описывает расширения в разделе «Extensions (with --ext):».
- X3: conntrack по образцу zapret2 (`src/ext/ctrack.c`): роли клиент и
  сервер, счётчики `n d b s p` обеих сторон, ретрансмиссии, MSS и окно,
  TTL ответа, связанные ICMP, таймауты `--ext-ctrack-timeouts`, предел
  `--ext-ctrack-max` с вытеснением, `--ext-ctrack-disable`. Диапазоны
  zapret2 и триггеры `FLOW:` (`n d b s p`, `rn…rp`, `state`, `retrans`) и
  `META:` (`ifin`, `ifout`, `mark`, из NFQUEUE). Дерево, чей диапазон
  позади, отсекается на потоке; когда отсечены все, поток идёт мимо
  стратегии. `apply --ext --ext-posdebug` печатает строки `posdebug`
  zapret2; CI сверяет их с официальным nfqws2 на одном захвате. Фича
  `ext_ctrack`. Подробно — `docs/EXT.md`.
- X4: распознавание L7 как в nfqws2 (`src/ext/l7.c`): 16 протоколов, 31
  тип payload, имя хоста из HTTP, TLS и QUIC, MTProto по первому пакету.
  Сборка ClientHello из нескольких сегментов TCP и нескольких QUIC
  Initial: пакеты удерживаются (вердикт ждёт, счётчик `held` в `stats`) и
  проходят стратегию со всем ClientHello; отменённая сборка отпускает их
  через стратегию, а не мимо неё, как nfqws2. Триггеры `L7:proto`,
  `L7:payload`, `L7:host`; опции `--ext-payload-disable`,
  `--ext-reasm-disable`, `--ext-reasm-max`. Маркеры позиций zapret2 (`host`,
  `midsld`, `sniext`…) для действий X5. Паритет закреплён выводом самого
  кода zapret2 по всем `files/fake/*.bin` и снятым ClientHello Chromium и
  curl (`tests/data/l7_expected.txt`), дифференциальный фаззинг
  `tests/fuzz/l7_diff.sh`. QUIC Initial расшифровывается во всех версиях,
  что знает zapret2 (v1, v2, черновики с 11, mvfst, Q050, T050, T051).
  Фича `ext_l7`. Подробно — `docs/EXT.md`.
- X5a: x-действия по функциям zapret2 (`lua/zapret-antidpi.lua`):
  `xfake`, `xsplit`, `xdisorder` (и `legacy`), `xtcpseg`, `xhostfake`,
  `xfakedsplit`, `xfakeddisorder`, `xsend`, `xmod` — синтаксис
  `имя{ключ=значение;...}` с одним поддеревом. Общие аргументы zapret2:
  TTL и autottl, seq/ack/ts, MD5, флаги TCP, заголовки расширения IPv6,
  `badsum`, `repeats`, `fwmark`, `ifout`, режимы IP ID, `ipfrag2`, фильтр
  `payload`; сегментация по MSS потока; на собранном ClientHello — целое
  сообщение на первом куске. `tls_mod` (`rnd`, `rndsni`, `sni=`, `dupsid`,
  `padencap`) и `genhost`. Встроенные блобы `fake_default_tls`,
  `fake_default_http`, `fake_default_quic`, `fake_quic_initial` собирает
  сама geneva; `--ext-blob` для своих; фейки BGP, ISAKMP, RDP, Bitcoin из
  zapret2 — в `files/fake/` (MIT). Отправка: метка `fwmark`, интерфейс
  `--ext-bind-fix4/6`, `SO_PRIORITY 6`, `IP_FREEBIND`; сделанные пакеты и
  вердикт уходят в порядке zapret2. Фича `ext_xact`. Подробно —
  `docs/EXT.md`.
- X5b: остальные функции zapret2 как x-действия: `xsynacksplit`,
  `xsynack`, `xwsize`, `xwssize` (с `forced_cutoff`), `xsyndata`, `xrst`,
  `xhttp{domcase;hostcase;methodeol;unixeol}`, `xudplen`, `xdhtdn`,
  `xtlsclone` (`tls_client_hello_clone`: полный разбор и сборка
  ClientHello, правка списка SNI), `xtag` (`detect_payload_str`: своя
  метка payload), `xlog` (`pass`/`pktdebug`/`posdebug`, событие `ext_pkt`),
  `xpcap{file;keep}` (`pcap` в любой точке дерева). Состояние пакета как
  таблица `desync` zapret2: блоб, сделанный `xtlsclone`, и метка `xtag`
  видны следующим действиям и деревьям этого пакета. Отсечка экземпляра
  на потоке (`instance_cutoff`) для `xwsize`, `xwssize`, `xsynack`,
  `xsynacksplit`, `xsyndata`. В `payload=` — любые имена (как в Lua).
- X5c: комбинаторы — оркестраторы zapret2 как x-действия с поддеревьями:
  `xwhen{iff;neg}(тогда,иначе)` (`condition`, `per_instance_condition`),
  `xstop{iff;neg}` (`stopif`), `xrepeat{repeats;iff;neg;stop;clear}(тело,остаток)`
  (`repeater`), `xcutoff{dir}` (`instance_cutoff`: отсечка дерева или леса на
  потоке). Условия zapret2 `cond_true`, `cond_false`, `cond_random`
  (`percent`), `cond_payload_str` (`pattern`), `cond_tcp_has_ts` и любые
  триггерные выражения (`FLOW:n:<5`, `L7:payload:http_req`, `TCP:flags:PA`).
  e2e: x-действия обходят цензоры 14, 15, 18, 19, 20; одинаковые с nfqws2
  v1.0.6 пакеты на проводе для 13 функций и оркестраторов.
- X6a: профили zapret2 в одном процессе (`run`, `apply`, `fw`): `--new[=имя]`,
  `--name`, `--skip`, `--template[=имя]`, `--import`; фильтры
  `--filter-l3`, `--filter-tcp`, `--filter-udp` (`~`, `*`, `0`),
  `--filter-icmp`, `--filter-ipp`, `--filter-l7`, `--filter-mark`; поиск
  первого профиля как `dp_match`, повторный поиск, когда известен протокол
  L7 потока, связанный ICMP — с профилем потока. Файл профилей
  `--ext-profile` (секции `[profile]` и `[template]`). Без `-p` порты для
  правил — из фильтров профилей; ICMP и протоколы `--filter-ipp`
  перехватываются (iptables, nft, WinDivert). Опции с необязательным
  значением (`--new=имя`). Фича `ext_profile`. e2e: два профиля дают те же
  пакеты, что профили nfqws2 v1.0.6.
- X6b: списки профилей zapret2: `--hostlist`, `--hostlist-domains`,
  `--hostlist-exclude`, `--hostlist-exclude-domains` (имя с поддоменами,
  `^имя` — без поддоменов, `!имя` — исключение), `--ipset`, `--ipset-ip`,
  `--ipset-exclude`, `--ipset-exclude-ip` (подсети IPv4/IPv6, двоичный
  поиск); те же ключи в `--ext-profile`, `--import` их копирует. Файлы в
  gzip (свой inflate по puff). Проверка в порядке `dp_match`,
  повторный поиск профиля потока, когда известно имя хоста. Файлы
  перечитываются при изменении (проверка раз в секунду), по SIGHUP и по
  новой команде управления `reload_lists` (ответ `files`). Фича
  `ext_lists`. e2e: профили со списками дают те же пакеты, что nfqws2
  v1.0.6; смена профиля по списку из gzip и его перечитывание по SIGHUP.
- X6c: автосписок zapret2 `--hostlist-auto` с параметрами
  `--hostlist-auto-fail-threshold`, `-fail-time`, `-retrans-threshold`,
  `-retrans-maxseq`, `-retrans-reset`, `-incoming-maxseq`, `-udp-out`,
  `-udp-in` и журналом `--hostlist-auto-debug`: неудачи по повторам
  запроса, RST и редиректу сервера, по счётчикам UDP; хост дописывается в
  файл, клиенту уходит RST (NFQUEUE). Кэш адресов (`ipcache`): имена из
  DNS-ответов и потоков (`--ext-ipcache-hostname`), TTL первого ответа
  сервера для autottl, `--ext-ipcache-lifetime`. Поток, профиль которого
  может появиться только по имени хоста, держит ClientHello из нескольких
  пакетов до имени. Фича `ext_autolist`. e2e: автосписок против цензора,
  сбрасывающего и выбрасывающего пакеты. Удержанный для сборки пакет на
  NFQUEUE сразу выбрасывается и потом отправляется заново, как в nfqws2:
  иначе TCP small queues задерживали следующий сегмент клиента.
- X7a: работа службой (только с `--ext`). Опции из файла `geneva CMD
  @FILE` (или `$FILE`; слова как в shell, `$NAME`, `#`-комментарии, без
  запуска команд), `--comment`. У `run`: `--dry-run` (проверить опции,
  стратегии и списки и выйти), `--daemon` (ждёт запуска и возвращает его
  код), `--pidfile`, `--user`/`--uid` (сброс root с `CAP_NET_ADMIN` и
  `CAP_NET_RAW`), seccomp по списку zapret2 (`--ext-seccomp=0` —
  выключить), `READY=1`/`STOPPING=1` для systemd, `--log-target syslog`.
  Правила firewall снимает root-помощник — и после SIGKILL движка.
  Команды управления `ext_flows` (потоки conntrack) и `ext_keys`
  (счётчики неудач автосписка). Предупреждение, когда `--mark` совпадает
  с меткой zapret2. Фича `ext_service`.
- X7b: правила firewall как у zapret2 (только с `--ext`, у `run` и `fw`):
  `--ext-first` по протоколам и направлениям, `--ext-wan` (список
  интерфейсов), `--ext-notrack frag` (только фрагменты и TCP без
  SYN/RST/ACK, predefrag), `--ext-ttl-icmp` (отбрасывание ICMP
  time-exceeded потоков из очереди), `--ext-flowoffload` с `--ext-lan`
  (свой flowtable nft, потоки из очереди не выгружаются), хуки
  `--fw-hook-pre/post`. Фильтр WinDivert winws2: `--wf-tcp/udp/icmp/ipp-in/out`,
  `--wf-iface`, `--wf-l3`, `--wf-tcp-empty`, `--wf-raw`, `--wf-raw-part`,
  `--wf-raw-filter`, `--wf-filter-lan`, `--wf-filter-loopback`,
  `--wf-priority`, `--wf-save` (на любой платформе). На Windows `--ext-wan`
  — список индексов интерфейсов. Фича `ext_fw`.
- X7c: фаззинг. Цели для каждого разборщика (пакеты, pcap, стратегии с
  x-действиями, JSON, L7, TLS, QUIC, gzip, списки, профили, значения
  опций), `geneva selftest --ext --fuzz N` (воспроизводимые входы по
  `--seed`, падения и зависания с номером входа, `--crash-dir`,
  `--seeds-out`), сборка для libFuzzer и AFL++ (`tests/fuzz/run.sh`), CI
  по 60 с на цель. Фича `ext_selftest`. Найдено и исправлено: число JSON
  вне диапазона `int64` (`json_get_int` и запись чисел — неопределённое
  поведение), ICMP без данных в распознавании L7, утечка пустого блоба `0x`.
- X8: seqtrack и x-действия, удлиняющие первое сообщение клиента:
  `xoob` (байт OOB, функция `oob` zapret2) и `xtlsrec` (первая запись TLS
  разрезана на две). Нумерация сдвигается на SYN. До подтверждения
  сообщения движок правит пакеты клиента без данных, переводит ack и края
  SACK сервера и при потере повторяет изменённое сообщение. `xdrip`: первые
  байты по одному сегменту с паузой. e2e: загрузка 100 МБ со сверкой
  SHA-256 и потерями (`tests/e2e/seqtrack.sh`).
- X9a: `run --ext --ext-auto observe` — наблюдение и детектор блокировок
  без изменения трафика. Первые пакеты каждого потока (любые порты) и ICMP
  unreachable копируются через NFLOG (`--ext-nflog-group`,
  `--ext-observe-first`; цепочки nft `obs_out`/`obs_in`, iptables
  `GENEVA_N_OBO`/`_OBI`). Классы `RETRANS`, `RST_IN`, `REDIRECT`,
  `UDP_NOANSWER` (детекторы zapret2 с его порогами), `RST_INJECT`,
  `BLACKHOLE_SYN`, `ICMP_PROHIBIT`; ключи порт, сеть, адрес и имя с тестом
  Вальда. События `ext_flow`, `ext_impaired`, `ext_class`, команда
  `ext_status`, поле `detect` в `ext_keys`, фича `ext_auto`. e2e против
  цензоров 14–18 и без цензора (`tests/e2e/censors_x.sh auto`).
- X9b: `--ext-auto observe` раз в секунду читает счётчики потоков из
  conntrack (ctnetlink) и находит заморозку (`FREEZE_N`: сервер замолчал на
  8–64 КБ, класс ключа — три заморозки одного размера), полку полисера
  (`THROTTLE`: ровная скорость ниже четверти ёмкости канала) и подмену DNS
  (`DNS_POISON`: адрес-заглушка или два ответа на запрос с разным TTL).
  Заблокированный такими классами ключ засчитывает успех строже. Событие
  `ext_link` о сбое своего канала, новые поля `ext_status`, цель фаззинга
  `ctnl`. e2e против цензоров 12, 13 и `dns`.
- X9c: `--ext-auto observe` на Windows: SNIFF-хэндл WinDivert с приоритетом
  выше движка видит каждый пакет ПК, детектор сам считает байты сервера
  (все классы X9a и X9b), поток начинают только исходящие пакеты ПК.
  `THROTTLE` не ставится, если в то же время такая же полка у потока к
  другой сети (это свой канал). Поле `source` (`nflog` или `windivert`) в
  `ext_status`. e2e без цензора `tests/e2e/auto_synth.sh` (long-poll,
  WebSocket, загрузки по 50 МБ; 30 минут — ни одного класса), Windows
  smoke в CI.
- X10a: многоочередной движок `run --ext --ext-workers N|auto` (Linux):
  у каждого воркера поток, очередь NFQUEUE (`--queue`..`--queue+N-1`),
  raw-сокет и копия стратегии; правила раскладывают потоки по хэшу адресов
  (iptables `--queue-balance A:B`, nft `queue num A-B`). Поля `workers` и
  `worker_pkts` в `stats`, `workers` в `status`. По умолчанию 1 воркер
  (отличие от плана). e2e `tests/e2e/workers.sh` (`BENCH=1` — замер 1 и 4
  воркеров).
- X10b: хирургический путь `run --ext` (Linux): соединение, с которым
  движок закончил (стратегия отрезана, профиль выбран, нет автосписка и
  seqtrack, ни один ключ не заблокирован), получает метку conntrack
  `--ext-healthy-mark on|MASK` (`on` — `0x10000000`, по умолчанию выключено) через
  вердикт `NF_REPEAT` и правила `CONNMARK`; дальше оно идёт мимо очереди.
  Политика ключей — снапшоты с QSBR, без блокировок у воркеров. `healthy`
  в `stats`, `policy` и `surgical` в `ext_status`. e2e
  `tests/e2e/surgical.sh`.
- X11a: автотюнер, селектор `rr` — точная семантика `circular` zapret2:
  руки профиля `--ext-arm STRATEGY` (повторяется), `--ext-tune
  rr[:fails=3][:time=60][:final=N][:key=NAME][:nld=N][:reqhost]...` с
  детекторами `standard_success_detector`/`standard_failure_detector` и
  ключом `standard_hostkey`; ключи общие для воркеров, `--ext-state FILE`
  хранит их между перезапусками. Событие `ext_arm`, `tuner` в
  `ext_status` и `ext_keys`. e2e `tests/e2e/censors_x.sh tune` (цензоры 14
  и 18, сверка с `circular` nfqws2).
- X11b: селектор `--ext-tune ts` — Thompson sampling: у ключа и руки
  Beta-распределение с дисконтом `gamma` (0.98), рука соединения —
  выборка Томпсона, ключ оседает на руке при P(лучшая) ≥ `p` (0.95) и
  `min_succ` (5) успехах (событие `ext_tuned`). Аргумент `propose` (у
  `rr` и `ts`): смена руки — событие `ext_proposal`, применяется командой
  `ext_approve {"proposal": N}`, `ext_reject` отклоняет руку для ключа;
  `ext_proposals` их перечисляет. e2e `censors_x.sh tunets tunepropose`.
- X11c: `--ext-auto propose|apply` — лечение: адрес или имя, которое
  детектор признал заблокированным, получает руки встроенного портфеля
  своего класса (TCP: `xsplit`, `xdisorder`, мультисплит, IP-фрагменты;
  QUIC: фейковый Initial, фрагменты) и Thompson sampling по своим
  соединениям; найденная рука идёт всем соединениям ключа, CUSUM по её
  неудачам возвращает ключ к перебору; ключ без рук или со всеми плохими
  — `UNTREATABLE` с перепроверкой через 1, 2, 4 … 64 минуты. `propose`
  ждёт `ext_approve` (предложения с `kind: "treat"`). Событие `ext_treat`,
  `treat` в `ext_status` и `ext_keys`. Детектор: короткий ответ сервера,
  закрытый FIN (или RST с TTL сервера), — успех. e2e `censors_x.sh treat`:
  цензоры 14–16 и 18–20 обходятся за 5–10 соединений, 17 —
  `untreatable` за 2.
- X11d: лечение ключей FREEZE_N и THROTTLE — успех засчитывается только
  строгий (поток передал больше `--freeze-bytes` или шёл быстрее порога
  замедления), цензоры 12 и 13 лечатся. `--ext-ga[=POP:GEN]` (Linux):
  ключ, у которого провалились все руки, получает генетический поиск —
  `geneva evolve` дочерним процессом (своя очередь `--queue`+64, начальная
  популяция из библиотеки, проба `tls`/`http` на адрес ключа); найденная
  стратегия — рука 8 ключа. Состояние `search` в `ext_treat`,
  `treat.search`/`treat.ga` в `ext_status`, `ga` в `ext_keys`.
  `--ext-treat-arms N,..` ограничивает портфель. e2e `censors_x.sh
  treat treatga`.
- X12a: `geneva resolve --ext` (перенос `mdig` zapret2: имена со stdin
  в адреса, потоки, `--family 4|6|46`, повторы `EAI_AGAIN`, журналы,
  `--dns-make-query`/`--dns-parse-query`) и `geneva ip2net --ext` (перенос
  `ip2net`: адреса в подсети, `--prefix-length`, `--v4-threshold`,
  `--v6-threshold`). `tests/e2e/tools.sh` сверяет их с бинарниками
  релиза zapret2.
- X12b: `geneva blockcheck --ext` — перенос `blockcheck2.sh` zapret2 со
  всей сеткой `blockcheck2.d/standard` (13 скриптов): тесты `http`,
  `tls12`, `tls13`, `http3`, проверка без обхода, уровни `veryquick`,
  `quick`, `standard`, `force`, повторы, ярлыки `need_*` и второй проход
  с `wssize`; каждая строка nfqws2 переводится в стратегию geneva
  (`src/ext/z2xlate.c`: x-действия, фильтры `--payload`/`--out-range` —
  `xwhen`) и проверяется вычислителем. Отчёт SUMMARY/COMMON/COVERAGE со
  стратегиями nfqws2 и geneva рядом, `--json`, `--print-grid` (сетка без
  проб), `--scripts`, `--ip`. Проба HTTP в режиме blockcheck2: код 400 и
  перенаправление на чужой домен — неудача. Фича `ext_blockcheck`.
  `tests/e2e/blockcheck_grid.sh` сверяет сетку со скриптами релиза
  zapret2 строка в строку на всех уровнях, IPv4 и IPv6.
- X14b: отчёт паритета `docs/PARITY.md` (все 132 строки матрицы плана).
  Скрипт службы pfSense (`packaging/pfsense`: модули ipfw и ipdivert, правила
  ipfw через `--firewall ipfw`), e2e в образе FreeBSD. Релиз собирает и
  FreeBSD, OpenBSD (x86_64, aarch64; динамически, как требует libc BSD),
  архивы содержат `packaging/` и фейки `files/fake`; BSD собираются zig
  0.17.1, остальные — прежним 0.14.1 (в libc zig 0.17 нет `__sync` для armv5). В `geneva
  version --json` — признаки расширений `ext_*` (таблица в
  `docs/PROTOCOL.md`).
- X14a: скрипты служб OpenRC (`packaging/openrc`), SysV init
  (`packaging/sysv`), runit и s6 (`packaging/runit/geneva`,
  `packaging/s6/geneva`) рядом с systemd, procd и Entware. Остановка снимает
  правила, `reload`/SIGHUP перечитывает стратегию. e2e
  `tests/e2e/initscripts.sh` гоняет SysV в netns, runit и s6 под настоящими
  `runsv` и `s6-supervise`, OpenRC — на заглушках `openrc-run` с запуском
  его команды.
- X13d: песочница `run --ext` на Windows, как `win_sandbox` у winws2:
  когда пошли пакеты, процесс теряет все привилегии, кроме
  `SeChangeNotifyPrivilege`, переходит на уровень Low и входит в job object
  без дочерних процессов. Файлы, которые run пишет позже (автосписки,
  `--ext-state`, `--pidfile`), и устройство WinDivert (для `set_filter`)
  получают метку Low. `--ext-sandbox 0` — без песочницы. Раздел Windows
  smoke проверяет токен процесса.
- X13c: фильтр профиля `--filter-ssid NAME,...` и `--filter-ssid-neg`
  (Linux: SSID интерфейса пакета по nl80211, без libmnl); ключи winws2
  `--ssid-filter`, `--nlm-filter`, их `-neg` и `--nlm-list[=all]`
  (Windows: WLAN API и Network List Manager через `LoadLibrary`, без сети
  пакеты проходят нетронутыми). Статические Linux-сборки на Android:
  `"os":"android"` в `version --json`, временные файлы в `$TMPDIR` или
  `/data/local/tmp`, подсказка про `--ip` без `/etc/resolv.conf`. e2e
  `tests/e2e/wlan.sh` (mac80211_hwsim, hostapd), `tests/e2e/android_env.sh`,
  раздел Windows smoke.
- X13b: исполнитель на FreeBSD и OpenBSD — divert-сокеты (`eng_divert.c`),
  правила ipfw (FreeBSD) и якорь pf `geneva/ПОРТ` (OpenBSD) ставятся сами и
  снимаются при выходе, `--firewall ipfw|pf`, `geneva fw print` на любой ОС;
  порт divert — `-q`. В `version --json` — признак `divert`. CI собирает
  под FreeBSD и OpenBSD (x86_64, aarch64) и гоняет юнит-тесты и e2e в
  официальном образе FreeBSD.
- X13a: двусторонняя обфускация `zapret-obfs.lua` zapret2 — x-действия
  `xwgobfs` (рукопожатия WireGuard под AES-GCM), `xippxor` (номер протокола
  и payload XOR), `xudp2icmp` (UDP как ICMP echo), `xsynhide` (SYN как ACK
  с меткой). Совместимы сами с собой и с nfqws2 (e2e `tests/e2e/obfs.sh`
  в CI). Перевод строк nfqws2 (`blockcheck`) знает эти функции.
  `xudp2icmp{cgnat;id_lifetime}` (из zapret2 1.0.7) переживает NAT
  оператора, меняющий идентификатор ICMP.
- X12c: проверки `blockcheck2.sh` вокруг стратегий в `geneva blockcheck`:
  DNS (системный резолвер против публичных DNS, уникальность адресов;
  сверх zapret2 — сравнение ответов UDP и TCP), DoH через curl при
  подмене DNS (`--secure-dns`, `--doh`, `--doh-servers`), тесты
  блокировки по порту и по IP с подсказкой, что заблокировано
  (`--skip-dnscheck`, `--skip-ipblock`, `--unblocked-domain`); в `--json`
  поля `dns`, `doh`, `checks`. Проба `tcp` с `connect_only`, адреса ответа
  пробы `dns` (`dns_out`), `probe_spawn` для команд.
- Паритет с zapret2 1.0.7 (`docs/PARITY.md` теперь сверяется с 1.0.7):
  `geneva blockcheck --priority N` (Windows, по умолчанию 2000, как
  winws2 в `blockcheck2.sh`: хэндл проверки видит пакеты раньше
  оставленного работать экземпляра); `--ext-flowoffload hardware`
  раскладывает мосты и VLAN на нижние устройства (Wi-Fi получает
  `ИМЯ.sta*` на ядре 6.17+); если ядро не берёт их все сразу, flowtable
  создаётся без устройств и каждое добавляется отдельно: неспособное к
  offload пропускается, а если у интерфейса не добавилось ни одно —
  пробуется он сам (`geneva fw print` печатает эти команды).

## v1.2.0

- `eval`/`evolve --probe external --workers N`: запросы `eval_request`
  нескольких воркеров идут одновременно (у каждого свой блок `lports`),
  контроллер отвечает по `id` в любом порядке. Раньше внешняя проба
  требовала `--workers 1`. Фича `external_workers` в `geneva version
  --json`. Контроллер с одним воркером работает без изменений.

## v1.1.1

- `fw`: iptables/nft работают и тогда, когда geneva запущена с
  игнорируемым SIGCHLD (так делает менеджер служб Keenetic): раньше каждый
  вызов считался «cannot run», и `geneva run` падал на первом правиле.
  Сообщение об ошибке теперь называет причину.

## v1.1.0

Внешний фильтр: стратегия применяется только к трафику заблокированных
ресурсов, несколько экземпляров работают одновременно (режим «Авто»
Zapret2_AutoTuner и zapret-gui). Все изменения аддитивные: прежние
аргументы, события, поля и коды выхода не менялись.

- Windows: `--filter EXPR` и `--filter-file PATH` у `run`, `eval`,
  `evolve`. У `run` выражение WinDivert заменяет фильтр из
  `-p/--proto/--dir/-4/-6`, у `eval`/`evolve` сужает перехват слотов. Всегда
  добавляется `and not loopback`. Выражение проверяется
  `WinDivertHelperCompileFilter`: ошибка — код 2, событие `error` с
  `where: "filter"` и `pos`. `geneva fw print` печатает итоговое выражение.
- Windows: команды управляющего сокета `set_filter` и `reload_filter` —
  смена фильтра на лету без потери пакетов и без обрыва соединений; событие
  `filter` (`source`: `start`, `set_filter`, `reload_filter`); поле
  `status.filter` (на Linux `null`). Строка запроса `set_filter` — до 1 МБ.
- Windows: `--first N` работает: движок сам считает пакеты по потокам
  (таблица до 65536 потоков, LRU). Новые счётчики `stats.passed_first` и
  `stats.flow_evictions`.
- Windows: `--priority N` (−30000…30000) — приоритет хэндла WinDivert;
  несколько экземпляров с непересекающимися фильтрами.
- Linux: `eval`/`evolve --firewall none`; `geneva fw print --local-ports
  BASE --workers N -q Q [--probe KIND]` печатает правила для слотов.
- `geneva version --json`: в `features` добавлены `filter`, `set_filter`,
  `first`, `firewall_none_eval`.
- Документация: раздел «Внешний фильтр: обход только заблокированного» в
  `docs/INTEGRATION.md` (nft-наборы для Linux, выражения WinDivert для
  Windows).

## v1.0.0

Первый релиз: язык стратегий Geneva, исполнитель (NFQUEUE, WinDivert),
подборщик и оценщик, server-side, библиотека, лабораторные цензоры.
