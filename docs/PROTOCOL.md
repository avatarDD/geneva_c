# Протокол управления и телеметрии (proto 1)

Этот документ — контракт для интеграции geneva в zapret-gui, Zapret2_AutoTuner
и скрипты. Версия протокола — поле `proto` в событии `start` и в ответе
`version`. Несовместимые изменения увеличивают её; новые поля и события
могут добавляться без смены версии, поэтому клиенты должны пропускать
незнакомые поля и события.

## Поток событий (JSON Lines)

Источники:
- `geneva run|evolve|eval --events -|stderr|FILE`: одна строка — один JSON-объект;
- подписка через управляющий сокет (`subscribe`), тот же формат.

У каждого события есть `ts` (мс с начала эпохи, UTC) и `ev` (тип).

| `ev` | Когда | Поля |
|---|---|---|
| `start` | запуск движка | `proto`, `version`, `mode` (`run`), `pid`, `backend` (`nfqueue`, `windivert`), `queue`, `ports`, `server_side` |
| `start` | запуск цензора (`geneva censor`, `docs/CENSOR.md`) | `proto`, `version`, `mode` (`censor`), `pid`, `censor`, `queue`, `ports` |
| `censorship` | (censor) цензор сработал | `censor`, `action` (`drop`, `rst`, `dns`), `src`, `dst`, `proto`, `sport`, `dport`, `injected` |
| `reset` | (censor) SIGHUP сбросил состояние цензора | — |
| `start` | запуск агента server-side (`geneva agent`) | `proto`, `version`, `mode` (`agent`), `pid` |
| `connected`, `disconnected` | (agent `--connect`) соединение с оценщиком | `addr` |
| `start` | запуск подборщика | `proto`, `version`, `mode` (`evolve`), `pid`, `population`, `generations`, `target`, `resume` |
| `generation` | (evolve) поколение оценено | `gen`, `unique`, `evaluated`, `avg_fitness`, `best_fitness`, `best` |
| `baseline` | (evolve) проба без стратегии | `blocked`, `fitness`, `outcome`, `detail` |
| `eval` | (evolve, eval) стратегия оценена | `strategy`, `fitness`, `runs`, `outcome` (`ok`, `reset`, `injected`, `connect_timeout`, `timeout`, `broken`, `failed`), `detail` |
| `eval_request` | (`--probe external`) контроллер должен сделать прогон и ответить в stdin (`docs/EVAL.md`) | `id`, `strategy`, `run`, `lports` |
| `result` | (evolve) поиск закончен | `stopped`, `best` — `[{"strategy", "avg_fitness", "runs"}]` |
| `strategy` | стратегия установлена (при старте, `set_strategy`, `reload`, SIGHUP) | `strategy` (каноническая строка) |
| `filter` | (Windows) фильтр WinDivert установлен: при старте и после каждой успешной смены | `filter` (итоговое выражение, с `and not loopback`), `source` (`start`, `set_filter`, `reload_filter`) |
| `ready` | правила firewall стоят (или открыт WinDivert), пакеты идут через движок | `backend`, `firewall` (`nft`, `iptables`, `windivert`, `none`) |
| `ready` | (agent) агент ждёт оценщика или начал к нему подключаться | `addr` |
| `state` | `ext_flows` | `limit` (необязателен, 1000) | (`--ext`) потоки conntrack (`docs/EXT.md`, X7a): `flows` — массив объектов `proto`, `client`, `cport`, `server`, `sport`, `state` (TCP: `syn`, `est`, `fin`), `age_ms`, `idle_ms`, `profile_n`, `profile`, `l7`, `host`, `incoming_ttl`, `autolist`, `out` и `in` (`n`, `d`, `b`; TCP: `s`, `win`, `mss`); `total`, `truncated`, `ctrack` |
| `ext_keys` | — | (`--ext`) счётчики неудач автосписка: `autolist` — массив `{profile_n, profile, file, fails: [{host, count, expire_s}]}`; с `--ext-auto` ещё `detect` — ключи детектора (как `impaired` у `ext_status`); с `--ext-arm` ещё `tuner` — массив `{key, arm, fails}` (до 1000); у `ts` ещё `mean` (средняя апостериорная доля успеха каждой руки) и `settled` (рука, на которой ключ осел, 0 — перебор); `proposal` — `{id, to}` ждущего предложения, `rejected` — отклонённые руки; с `--ext-auto propose\|apply` ещё `treat` — массив `{key, level (ip, host), state, class, arm, strategy, ga (стратегия генетического поиска, рука 8), arms: [{arm, tries, ok}]}` (до 256) |
| `ext_status` | — | (`--ext`) `auto` (`observe`, `propose`, `apply` или `off`); с `--ext-auto propose\|apply` — `treat`: `{mode, arms, proposed, trial, treat, untreatable}` (ключей в каждом состоянии); с `--ext-auto`: `source` (`nflog` на Linux, `windivert` на Windows), `nflog_group` (только Linux), `observing`, `packets`, `lost` (сколько раз ядро теряло копии), `flows`, `flows_ok`, `flows_failed`, `keys`, `counters` (байты потоков считаются: ctnetlink работает или, на Windows, их считает сам детектор), `watched` (потоков под счётчиками), `capacity` (ёмкость канала C, байт/с, 0 — неизвестна), `link_degraded`, `impaired` — массив `{key, level (port, net, ip, host), impaired, class, flows, fails, classes: {КЛАСС: число}}` ; `policy` — `{gen, keys, retired}` (поколение политики ключей, ключей в ней, заменённых снапшотов не освобождено) и `surgical` (хирургический путь включён); с `--ext-arm` — `tuner`: `{keys, rotations, proposals, settled, state}` (ключей, смен рук, ждущих предложений, осевших ключей `ts`, файл `--ext-state`); с профилями (файлы `--ext-profile` или сегменты `--new`) — `profiles`: массив `{profile_n, profile, strategy, l3, tcp, udp, lists, arms}` (текст стратегии, версии IP, порты сервера (`*` — портового фильтра нет: все порты, `~ПОРТ` — «кроме ПОРТ», `0` — портов нет; с фильтрами по другим протоколам и без своего протокол не берётся вовсе), сколько списков, рук тюнера) (`docs/EXT.md`, X6a, X6c, X9a, X9b, X9c, X10b, X11a, X11b, X11c, X11d) |
| `pause` / `resume` | `state` (`paused`, `running`) |
| `stats` | каждые `--stats-interval` с (по умолчанию 10 с, если есть `--events` или `--control`), по SIGUSR1 и при выходе | см. ниже |
| `ext_flow` | (`--ext-auto`) поток с неудачей | `proto`, `client`, `cport`, `server`, `sport`, `host` (если известно), `class` (`RETRANS`, `RST_IN`, `RST_INJECT`, `REDIRECT`, `UDP_NOANSWER`, `BLACKHOLE_SYN`, `ICMP_PROHIBIT`, `FREEZE_N`, `THROTTLE`, `DNS_POISON`), `why`; успех, который потом оказался заморозкой, замедлением или подменой DNS, тоже даёт `ext_flow` |
| `ext_impaired` | (`--ext-auto`) ключ стал заблокированным или снова здоровым | `key`, `level` (`port`, `net`, `ip`, `host`), `impaired`, `class` (у заблокированного), `flows`, `fails` |
| `ext_class` | (`--ext-auto`) у заблокированного ключа сменился класс | `key`, `level`, `class`, `flows`, `fails` |
| `ext_link` | (`--ext-auto`) неудачи у 30 % и больше адресов за 30 с (хотя бы у 5): скорее сбой своего канала (`degraded: true`), или это прошло (`false`) | `degraded`, `bad`, `active` |
| `ext_arm` | (`--ext-arm`) ключ тюнера перешёл на другую руку (у `propose` — после `ext_approve`) | `key` (`ТАБЛИЦА/КЛЮЧ`), `arm` (с 1), `arms`, `final` (рука `final`: дальше не меняется) |
| `ext_proposal` | (`--ext-tune ...:propose`) тюнер предлагает перевести ключ на другую руку; ключ остаётся, пока предложение не принято (`ext_approve`) или не отклонено (`ext_reject`); у ключа одно предложение за раз | `id`, `key`, `from`, `to` (руки с 1), `arms`, `selector` (`rr`, `ts`); у предложения лечения (`--ext-auto propose`) — `id`, `key`, `kind: "treat"`, `class`, `arms` (сколько рук у класса); у найденной генетическим поиском руки (`--ext-ga`) — `arms: 1` и её `strategy` |
| `ext_treat` | (`--ext-auto propose\|apply`) лечение заблокированного адреса или имени сменило состояние: `proposed` (ждёт `ext_approve`), `trial` (соединения ключа перебирают руки портфеля класса), `treat` (рука найдена, её получают все соединения), `untreatable` (рук для класса нет или все не помогли; `retry_s` — когда перепроверка), `search` (все руки не помогли, ключу ищет руку `geneva evolve`, `--ext-ga`; найденная — рука 8) | `key`, `state`, `class`, `arm` (с 1) и `strategy` (у `treat`), `retry_s` (у `untreatable`, 0 — без перепроверки), `why` |
| `ext_tuned` | (`--ext-tune ts`) ключ осел на руке: P(лучшая) ≥ `p` и успехов ≥ `min_succ` (`arm` — она), или рука перестала быть лучшей и перебор начался снова (`arm` 0) | `key`, `arm`, `p` |
| `ext_pkt` | (`--ext`) пакет прошёл x-действие `xlog` (`docs/EXT.md`, X5b) | `dir` (`out`, `in`), `tree`, `l7payload`, `len`; по параметрам — `msg`, `pkt`, `pos`, `hex`; у куска собранного сообщения `piece`, `pieces` |
| `log` | сообщение лога (в `--log-format json` и для подписчиков) | `level`, `mod`, `msg` |
| `error` | ошибка | `where` (`strategy`, `nfqueue`, `rawsend`, `firewall`, `windivert`, `control`, `reload`, `filter`), `message`; у `filter` для некомпилируемого выражения ещё `pos` |
| `dropped` | только подписчику: он читал слишком медленно и потерял события | `count` |
| `exit` | завершение | `code` (код возврата), `reason` (`signal`, `control`, `duration`, `error`; у evolve — `done`, `signal`, `not_blocked`, `error`) |

Поля `stats` (и ответа на команду `stats`):

| Поле | Смысл |
|---|---|
| `uptime_ms` | время работы |
| `paused` | движок на паузе |
| `pkts_out`, `pkts_in` | пакеты, пришедшие из очереди, по направлениям |
| `triggered` | пакеты, на которых сработало хотя бы одно дерево |
| `accepted` | вердикты «пропустить» |
| `modified` | пакеты, ушедшие вердиктом с изменёнными байтами |
| `dropped` | пакеты, отброшенные стратегией |
| `injected` | дополнительные пакеты, отправленные движком (raw-сокет или WinDivert) |
| `delayed` | пакеты, отложенные `sleep` |
| `pending` | отложенные пакеты, ещё не отправленные |
| `send_errors`, `verdict_errors`, `parse_errors` | ошибки |
| `overruns` | переполнения очереди сокета (ядро теряло пакеты для движка); на Windows с `--ext-workers` — переполнения очереди воркера (пакет ушёл нетронутым) |
| `passed_first` | (`--first` на Windows) пакеты сверх первых N своего потока, пропущенные без стратегии |
| `flow_evictions` | (`--first` на Windows) живые потоки, вытесненные из заполненной таблицы (65536) |
| `held` | (`--ext`) пакеты, задержанные до конца сборки ClientHello; потом они отправляются заново через стратегию |
| `healthy` | (`--ext` на Linux с `--ext-healthy-mark`) соединения, которые движок отпустил мимо очереди (хирургический путь, `docs/EXT.md`, X10b) |
| `workers`, `worker_pkts` | (`--ext-workers` больше 1) число воркеров и пакеты каждого из них (`pkts_out + pkts_in`, по воркерам, 0 — первый): как потоки легли на воркеров |
| `out_trees`, `in_trees` | `[{"tree": "...", "fired": N}]` — срабатывания каждого дерева (с `--ext-workers` — сумма по копиям стратегии всех воркеров) |

## Управляющий сокет

`geneva run --control ADDR [--control-token TOKEN]`, где ADDR:
- `unix:/var/run/geneva.sock` (Linux, роутеры). Файл создаётся с правами
  0600 и удаляется при выходе. Если файл остался от убитого процесса, он
  заменяется; если сокет живой, запуск завершается ошибкой;
- `tcp:PORT` — 127.0.0.1:PORT;
- `tcp:HOST:PORT`, `tcp:[::1]:PORT`. Адрес не из loopback требует токен.

Токен также берётся из переменной `GENEVA_CONTROL_TOKEN`. Одновременно
обслуживается до 16 клиентов.

Обмен построчный: клиент шлёт JSON-объект и `\n`, сервер отвечает одной
строкой с тем же `id` (число или строка, необязателен):

```
-> {"id":1,"cmd":"status"}
<- {"id":1,"ok":true,"mode":"run","state":"running",...}
-> {"id":2,"cmd":"set_strategy","strategy":"[TCP:flags:PA]-drop-| \\/"}
<- {"id":2,"ok":false,"error":"..."}
```

Строка запроса — не длиннее 64 КБ, у `set_filter` — до 1 МБ (фильтр на
много адресов). Более длинная строка получает `ok:false` («request line too
long»), и соединение закрывается. Подписчику события приходят в то же
соединение; у событий нет `ok`, у ответов есть, так их и различают.

### Команды

| Команда | Параметры | Ответ / действие |
|---|---|---|
| `auth` | `token` | нужен первым, если задан токен (до него доступны только `auth` и `ping`). Неверный токен закрывает соединение |
| `ping` | — | `ts` |
| `version` | — | `version`, `proto` |
| `subscribe` / `unsubscribe` | — | включить / выключить поток событий в это соединение |
| `status` | — | `mode`, `state`, `version`, `pid`, `uptime_ms`, `backend`, `queue`, `ports`, `server_side`, `firewall`, `filter` (текущее выражение WinDivert; на Linux `null`), `filter_file`, `log_level`, `strategy`, `strategy_file`; с `--ext-workers` больше 1 ещё `workers` (на Linux — очереди `queue` .. `queue + workers - 1`) |
| `stats` | — | поля `stats` |
| `reset_stats` | — | обнулить счётчики и состояние стратегии (gas триггеров) |
| `set_strategy` | `strategy` | заменить стратегию; ответ — каноническая `strategy`. Ошибка разбора оставляет прежнюю. С `profile` — стратегия этого профиля (файл `--ext-profile` или сегмент `--new`): ответ `profile`, `profile_n`, `strategy`, прежняя остаётся при ошибке разбора. Профиль с `--ext-arm` и профиль 1 командной строки отказывают (`ok:false`). Нестроковые `profile`/`strategy`/`strategy_file`, оба значения разом — `ok:false` |
| `set_strategy` | `profile`, `strategy` или `strategy_file` | стратегия одного профиля по имени: перечитывается из файла или берётся из текста, разбирается и заменяет профилю прежнюю; воркеры получают свою копию, событие `strategy` несёт `profile`. Новые стратегия и копии воркеров готовятся до подмены и применяются все разом или никакие; нестроковое значение — `ok:false`; `strategy` и `strategy_file` вместе — `ok:false` |
| `reload` | — | перечитать `--strategy-file`. С `--ext-profile` — файлы профилей читаются заново: стратегии и списки меняются на лету, собственный `--strategy-file` движка не трогается (его перечитывает SIGHUP); `ok:false`, если изменился набор профилей (имена или порядок), фильтры (порты, L3, L7, метка, SSID, IP-протоколы, автосписок) или руки (`--ext-arm`, `--ext-tune`) — правила firewall следуют фильтрам, руки стоят у воркеров. Ответ — `profiles`, `files` |
| `set_filter` | `filter` | (Windows) заменить фильтр WinDivert на лету (`docs/ENGINE.md`); ответ — итоговый `filter`. Некомпилируемое выражение: `ok:false`, `error`, `pos`, прежний фильтр остаётся. На Linux `ok:false`, `error: "windows only"` |
| `reload_filter` | — | (Windows) перечитать `--filter-file` и установить, как `set_filter`; без `--filter-file` — `ok:false`. На Linux `ok:false`, `error: "windows only"` |
| `ext_proposals` | — | (`--ext`) ждущие предложения тюнера: `proposals` — массив `{id, key, from, to, arms}`; предложения лечения (`--ext-auto propose`) — `{id, key, kind: "treat", class, arms}` |
| `ext_approve` | `proposal` (число или строка с числом) | (`--ext`) принять предложение: ключ переходит на руку `to` (событие `ext_arm`); ответ — `key`, `arm`; у предложения лечения ключ начинает перебор рук, ответ — `key`, `state: "trial"`. Нет такого — ошибка. `geneva ctl ext_approve proposal=N` |
| `ext_reject` | `proposal` | (`--ext`) отклонить: ключ остаётся, рука `to` больше ему не предлагается (до правки `--ext-state`); ответ — `key`, `refused`. Отклонённое лечение: ключ `untreatable` без перепроверки, пока не станет здоровым; ответ — `key`, `state` |
| `reload_lists` | — | (`--ext`) перечитать файлы `--hostlist*`, `--ipset*` всех профилей (`docs/EXT.md`); ответ — `files`, сколько перечитано. Без `--ext` — `unknown command`. SIGHUP делает то же |
| `pause` / `resume` | — | на паузе пакеты проходят без изменений, правила остаются |
| `log_level` | `level` (необязателен) | установить / узнать уровень: `error`, `warn`, `info`, `debug`, `trace` |
| `stop` | — | корректный выход со снятием правил (`exit` с `reason: control`) |

У `geneva evolve` и `geneva eval` управляющего сокета нет: ими управляют
сигналы (SIGINT/SIGTERM — остановка с сохранением checkpoint), а
прогресс идёт событиями. Агент server-side (`geneva agent`) говорит по
тому же протоколу и добавляет команды `hello` и `probe`
(`docs/SERVER_SIDE.md`).

### geneva ctl

```
geneva ctl -c unix:/var/run/geneva.sock status
geneva ctl set_strategy strategy='[TCP:flags:PA]-fragment{tcp:8:True}-| \/'
geneva ctl log_level level=debug
geneva ctl subscribe --until exit          # поток событий до выхода движка
geneva ctl --json '{"cmd":"pause"}'
```

Адрес по умолчанию — `$GENEVA_CONTROL` или `unix:/var/run/geneva.sock`,
токен — `-t` или `$GENEVA_CONTROL_TOKEN`. Печатается ответ сервера,
код возврата 1 при `ok:false`, 6 при ошибке соединения.

### Возможности сборки

`geneva version --json` даёт массив `features`. Новые пути интеграторы
включают по этим флагам, а не по номеру версии:

| Флаг | Где | Смысл |
|---|---|---|
| `nfqueue` / `windivert` | Linux / Windows | бэкенд движка |
| `ipv6`, `pcap`, `control` | везде | IPv6, `--pcap`, управляющий сокет |
| `filter` | Windows | `--filter`, `--filter-file`, `--priority` |
| `set_filter` | Windows | команды `set_filter`, `reload_filter`, событие `filter` |
| `first` | Linux, Windows | `--first N` работает (Windows: счёт в движке, с 1.1) |
| `firewall_none_eval` | Linux | `eval`/`evolve --firewall none` |
| `external_workers` | везде | `--probe external` с `--workers N`: запросы воркеров идут одновременно, ответы по `id` в любом порядке (с 1.2) |
| `divert` | FreeBSD, OpenBSD | бэкенд движка — divert-сокеты, правила ipfw или pf (с 2.0) |

Расширения `--ext` (с 2.0, `docs/EXT.md`) идут в конце списка; в сборке
`make EXT=0` их нет:

| Флаг | Где | Смысл |
|---|---|---|
| `ext` | везде | ключ `--ext` у `run`, `check`, `apply`, `eval`, `evolve`, `fw` |
| `ext_crypto` | везде, кроме `make EXT_CRYPTO=0` | AES-GCM, HKDF: расшифровка QUIC Initial, `fake_quic_initial`, `xwgobfs` |
| `ext_ctrack` | везде | conntrack, триггеры `FLOW:` и `META:`, `--ext-ctrack-*` |
| `ext_l7` | везде | распознавание L7, сборка ClientHello и QUIC, триггеры `L7:` |
| `ext_xact` | везде | x-действия (`xfake`, `xsplit`, …), блобы `--ext-blob`, комбинаторы |
| `ext_profile` | везде | профили `--new`/`--template`/`--import`, `--filter-*`, `--ext-profile` |
| `ext_profile_runtime` | везде | X6d: `ctl set_strategy profile=`, `ctl reload` файлов `--ext-profile`, `profiles` в `ext_status` |
| `ext_lists` | везде | `--hostlist*`, `--ipset*`, gzip, команда `reload_lists` |
| `ext_autolist` | везде | `--hostlist-auto*`, `--ext-ipcache-*` |
| `ext_service` | везде (часть — Linux) | `@FILE`, `--dry-run`, `--pidfile`, `--daemon`, `--user`/`--uid`, seccomp, syslog, команды `ext_flows`, `ext_keys` |
| `ext_fw` | везде | `--ext-first`, `--ext-wan`/`--ext-lan`, `--ext-notrack`, `--ext-ttl-icmp`, `--ext-flowoffload`, `--fw-hook-*`, `--wf-*` |
| `ext_selftest` | везде | `geneva selftest --ext --fuzz N` |
| `ext_auto` | Linux, Windows | `--ext-auto observe`, события `ext_flow`, `ext_impaired`, `ext_class`, `ext_link`, команда `ext_status` |
| `ext_tools` | везде | `geneva resolve --ext`, `geneva ip2net --ext` |
| `ext_blockcheck` | везде | `geneva blockcheck --ext` |
| `ext_seqtrack` | везде | `xoob`, `xtlsrec`, `xdrip` |
| `ext_tuner` | везде | `--ext-arm`, `--ext-tune rr\|ts`, `--ext-state`, событие `ext_arm`, `ext_tuned`, предложения `ext_proposal` и команды `ext_proposals`, `ext_approve`, `ext_reject` |
| `ext_treat` | Linux, Windows | `--ext-auto propose\|apply`, `--ext-treat-arms`, событие `ext_treat` |
| `ext_obfs` | везде | `xwgobfs`, `xippxor`, `xudp2icmp`, `xsynhide` |
| `ext_xgen` | везде | `evolve --ext` делает новые x-действия и меняет их параметры (`docs/EVOLVE.md`, «x-действия»); без фичи x-действия только скрещиваются |
| `ext_workers` | Linux, Windows | `--ext-workers N` |
| `ext_surgical` | Linux | `--ext-healthy-mark`, счётчик `healthy` |
| `ext_ga` | Linux | `--ext-ga` |
| `ext_ssid` | Linux | `--filter-ssid`, `--filter-ssid-neg` у профиля |
| `ext_nlm` | Windows | `--ssid-filter`, `--nlm-filter`, `--nlm-list` |
| `ext_sandbox` | Windows | песочница `run --ext`, `--ext-sandbox` |

## Сигналы (POSIX)

| Сигнал | Действие |
|---|---|
| SIGHUP | перечитать `--strategy-file`; у `geneva censor` — сбросить состояние цензора |
| SIGUSR1 | событие `stats` |
| SIGINT, SIGTERM | выход со снятием правил firewall |

## Коды возврата

| Код | Смысл |
|---|---|
| 0 | успех |
| 1 | ошибка выполнения; у `geneva ctl` — ответ `ok:false` |
| 2 | неверные аргументы |
| 3 | стратегия не разбирается |
| 4 | нет прав или модулей ядра (NFQUEUE, raw-сокеты) |
| 5 | правила firewall не применились |
| 6 | ошибка ввода-вывода (файл, сокет) |
| 7 | (evolve) цель доступна без стратегии |
