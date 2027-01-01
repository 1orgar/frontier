(() => {
  const TOKEN_KEY = "frontier_jwt_token";
  const EXP_KEY = "frontier_jwt_exp";
  const USER_KEY = "frontier_jwt_user";
  const LANG_KEY = "frontier_lang";

  function detectBrowserLang() {
    try {
      const saved = (localStorage.getItem(LANG_KEY) || "").toLowerCase();
      if (saved === "en" || saved === "ru") return saved;
      const navLangs =
        Array.isArray(navigator.languages) && navigator.languages.length > 0
          ? navigator.languages
          : [navigator.language || ""];
      const primary = String(navLangs[0] || "").trim();
      if (/^ru\b/i.test(primary) || /-RU\b/i.test(primary)) {
        return "ru";
      }
    } catch (_) {}
    return "en";
  }

  let currentLang = detectBrowserLang();
  const tr = (enStr, ruStr) => (currentLang === "ru" ? ruStr : enStr);
  let lastOidcProviderName = "";
  let lastFacetsPayload = null;

  const EN_DOM_TEXT = {};
  const EN_DOM_HTML = {};
  const EN_DOM_PH = {};
  const EN_DOM_TITLE = {};

  const RU_DOM = {
    "login.kicker": "Защита периметра L3/L4 и устойчивость сессий",
    "login.subtitle": "Ядерный щит · L3/L4 шейпинг · Целостность сессий",
    "login.oidc": "Войти по OIDC",
    "login.divider": "или локальный ключ",
    "login.user": "Оператор",
    "login.pass": "Ключ доступа",
    "login.submit": "Открыть консоль (HS256 JWT)",
    "noacc.kicker": "Ролевой контроль доступа · HTTP 403",
    "noacc.title": "Нет доступа",
    "noacc.subtitle": "Роль оператора не назначена",
    "noacc.badge": "БЕЗ РОЛИ",
    "noacc.desc": "Учётная запись успешно аутентифицирована, но ей не назначена роль оператора Frontier (admin, editor или viewer). Обратитесь к администратору для выдачи прав доступа в провайдере SSO.",
    "noacc.logout": "Выйти из аккаунта",
    "hdr.sync": "Синхронизация с ядром...",
    "nav.overview": "Обзор",
    "nav.xray": "Рентген",
    "nav.analytics": "Аналитика",
    "nav.shield": "Защита",
    "nav.params": "Параметры",
    "nav.logs": "Журнал",
    "hdr.logout": "Выход",
    "ov.s1_title": "Ключевые показатели узла",
    "ov.kpi_status": "Состояние / Uptime",
    "ov.kpi_uptime_init": "nftables: проверка...",
    "ov.kpi_threat": "Индекс вмешательства",
    "ov.kpi_delivery": "Целостность сессий",
    "ov.kpi_fastpath": "Fast-Path & Потоки",
    "ov.kpi_shield": "Ядерный щит (Ban + SYN)",
    "ov.kpi_raw": "Эмиссии SOCK_RAW",
    "ov.s2_title": "Осциллограмма трафика в реальном времени",
    "ov.r3m": "3 мин",
    "ov.r15m": "15 мин",
    "ov.r1h": "1 час",
    "ov.ch_pkt_title": "Пакетный тракт NFQUEUE (pkt/s)",
    "ov.leg_in": "Входящие",
    "ov.leg_alt": "Шейпинг (Win/Slice)",
    "ov.ch_syn_title": "Шейпинг рукопожатий (/мин) и ядерный сброс SYN + Ban (/сек)",
    "ov.leg_sh_pm": "Шейпинг / мин",
    "ov.leg_syn_s": "SYN drops / с",
    "ov.leg_ban_s": "Ban drops / с",
    "ov.s3_title": "Матрица трафика по доменам TLS SNI",
    "ov.s3_sub": "Распределение рукопожатий, HTTP/2 (ALPN h2) и сторонних SNI сканеров",
    "ov.th_sni": "Домен SNI",
    "ov.th_mode": "Режим тракта",
    "ov.th_hs": "Рукопожатий",
    "ov.th_last": "Последняя активность",
    "ov.sni_empty": "Ожидание TLS-рукопожатий...",
    "ov.s4_title": "32 профиля L3/L4-шейпинга (12 базовых + 20 гибридов) и 24 детектора",
    "ov.strat_matrix": "Матрица базовых и 4-фазных гибридных профилей",
    "ov.ucb1_dist": "Ансамбли + Int8 ML + Каузальный DAG",
    "ov.anom_title": "Детекторы транспортных аномалий и спуфинга",
    "ov.anom_sub": "Проактивные эвристики H1–H24",
    "ov.s5_title": "Клиентские подсети /24 & /48 (UCB1 Bandit)",
    "ov.s5_hint": "Кликните по подсети, чтобы раскрыть реальные IP, регион и оператора ASN",
    "common.expand_ips": "Раскрыть все IP",
    "ov.th_subnet": "Подсеть",
    "ov.th_pref_strat": "Оптимальный профиль",
    "ov.th_ok": "Успешно",
    "ov.th_fail": "Сбоев",
    "ov.th_wr": "Win-Rate",
    "ov.th_score": "Очки аномалий",
    "common.action": "Действие",
    "ov.sub_empty": "Подсети пока не зафиксированы",
    "xr.s1_title": "Контрольные сегменты, изоляция зондов JA4 и QUIC / HTTP/3",
    "xr.sub_decoys": "Контрольные сегменты с ограниченным TTL",
    "xr.sub_cloaked": "Зондов изолировано на cover-бэкенд",
    "xr.lbl_paced": "Micro-Paced слайсы",
    "xr.sub_paced": "Тайминг-колесо 0.8..2.2 мс",
    "xr.lbl_immune": "CGNAT Иммунитет",
    "xr.sub_immune": "Верифиц. мобильных NAT",
    "xr.s2_title": "Побайтовый рентген рукопожатий в реальном времени",
    "xr.s2_hint": "Карта сегментации TCP/TLS и UDP/QUIC, JA4, калибровка TTL и GeoIP оператора",
    "xr.empty": "Ожидание захвата рукопожатий TCP/TLS или UDP/QUIC...",
    "sh.s1_title": "Состояние ядерного щита фильтрации (до conntrack)",
    "sh.kpi_active": "Активных блокировок",
    "sh.status_on": "Щит активен",
    "sh.kpi_auto": "Авто-банов сканеров",
    "sh.sub_auto": "За время работы демона",
    "sh.kpi_kernel": "Отбито ядром (ban_drops)",
    "sh.kpi_nfq": "Отбито в NFQUEUE",
    "sh.sub_nfq": "Сброс in-flight пакетов",
    "sh.sub_cgnat": "Защищено от авто-бана",
    "sh.s2_title": "Ручная блокировка и политика авто-защиты",
    "sh.man_title": "Ручная блокировка IP / Подсетей CIDR",
    "sh.lbl_target": "IP-адрес или CIDR (списком — по одному в строке или через запятую)",
    "sh.lbl_ttl": "Длительность блокировки",
    "sh.ttl_1h": "1 час",
    "sh.ttl_6h": "6 часов",
    "sh.ttl_24h": "24 часа",
    "sh.ttl_7d": "7 дней",
    "sh.ttl_30d": "30 дней",
    "sh.ttl_perm": "Навсегда (Permanent)",
    "sh.lbl_reason": "Причина / Метка",
    "sh.btn_ban": "Заблокировать в ядре Linux",
    "sh.btn_scanners": "Блок глобальных сканеров (Censys / Shodan / Shadowserver · 23 CIDR)",
    "sh.auto_title": "Автоматическая защита от сканеров и зондов",
    "sh.auto_sub": "Детектирование Shodan/Censys/ZGrab2, не-TLS пакетов на :443, перебора SNI и SYN-всплесков",
    "sh.ab_nontls": "Страйки: Не-TLS пейлоад на :443 (0=выкл)",
    "sh.ab_nosni": "Страйки: Скан по IP без SNI (0=выкл)",
    "sh.ab_foreign": "Страйки: Неразрешённые SNI (0=выкл)",
    "sh.ab_syn": "Страйки: TCP SYN-флуд (0=выкл)",
    "sh.ab_rawsyn": "Страйки: Raw-SYN masscan/zmap ΔTTL (H13, 0=выкл)",
    "sh.ab_drip": "Страйки: Капельный недосланный TLS (H18, 0=выкл)",
    "sh.ab_suffixes": "Разрешённые корневые суффиксы SNI",
    "sh.btn_save_ab": "Сохранить политику авто-бана",
    "sh.s3_title": "Радар сканеров и неавторизованных зондов",
    "sh.s3_sub": "Подозрительные хосты с не-TLS пейлоадом, отсутствием SNI или чужими доменами",
    "sh.th_ip": "IP-адрес",
    "sh.th_reason": "Классификация",
    "sh.th_sample": "Образец пейлоада / SNI",
    "sh.th_strikes": "Страйки",
    "common.time": "Время",
    "common.status": "Статус",
    "sh.susp_empty": "Подозрительной активности пока не обнаружено",
    "common.export_json": "Экспорт JSON",
    "sh.btn_purge": "Очистить авто-баны",
    "sh.th_target": "IP / Подсеть",
    "sh.th_source": "Источник",
    "sh.th_ban_reason": "Причина",
    "sh.th_rem_ttl": "Осталось TTL",
    "sh.th_dropped": "Сброшено в движке",
    "sh.th_created": "Добавлен",
    "sh.bans_empty": "Активных блокировок нет",
    "cfg.s1_title": "Горячая калибровка тракта Frontier",
    "cfg.btn_reload": "Перечитать с узла",
    "cfg.btn_reset": "Сбросить телеметрию",
    "cfg.presets_lbl": "Пресеты калибровки:",
    "cfg.pr_balanced": "Balanced Shield (12 профилей UCB1 + DAG)",
    "cfg.sec_poly": "Адаптивный шейпинг и эвристики",
    "cfg.opt_poly": "polymorphic (Авто-обучение UCB1 + Каузальный DAG · 12 профилей)",
    "cfg.opt_s1": "single-hole (S1 · Вырез SACK-блока по SNI)",
    "cfg.opt_s2": "disorder-reverse (S2 · Обратный порядок сегментов)",
    "cfg.opt_s3": "dual-hole (S3 · Два независимых блока SACK)",
    "cfg.opt_s4": "multi-slice (S4 · Многосегментная реверс-нарезка)",
    "cfg.opt_s5": "record-guillotine (S5 · Нарезка по 5Б заголовкам TLS Record)",
    "cfg.opt_s6": "paced-checkerboard (S6 · Чередование + MicroPacer)",
    "cfg.opt_s7": "paws-teardown (S7 · Full-TTL PAWS TLS-Alert каждые 4 КиБ)",
    "cfg.opt_s8": "window-cascade (S8 · 3-ступ. каскад окна 0 потерь)",
    "cfg.opt_s9": "decoy-free-microslice (S9 · Микро-нарезка без обманок для IX/ECMP)",
    "cfg.opt_s10": "ccs-ack-gate (S10 · Широкое окно + RTT-барьер перед CCS/Cert)",
    "cfg.opt_s11": "jitter-frame-morph (S11 · Апериодические простые длины кадров)",
    "cfg.opt_s12": "inorder-record-step (S12 · 100% строгий In-Order для PEP)",
    "cfg.lbl_pmin": "Micro-Pace Min (мкс)",
    "cfg.lbl_pmax": "Micro-Pace Max (мкс)",
    "cfg.sec_win": "Калибровка TCP-окон и шейпинга",
    "cfg.lbl_sawin": "Окно SYN+ACK (2..65535)",
    "cfg.lbl_ackwin": "Окно зажатых ACK",
    "cfg.lbl_hstart": "Hole Start (Б)",
    "cfg.lbl_hend": "Hole End (Б)",
    "cfg.lbl_wsb": "Шейпинг исходящего залпа (Б, 0=выкл)",
    "cfg.lbl_wsp": "Лимит пакетов шейпинга",
    "cfg.chk_lsdrift": "Динамический дрейф эпох на 10+ мин сессиях (<code>long_session_drift_enabled</code>)",
    "cfg.sec_sni": "Маршрутизация доменов TLS SNI",
    "cfg.sec_for": "Форензика и ротация сегментов (seg / dec)",
    "cfg.lbl_fdisk": "Квота архива на диске (МБ)",
    "cfg.lbl_fsamp": "Сэмплинг OK-сессий (1:N, аномалии = 100%)",
    "cfg.lbl_frot": "Интервал ротации сегментов (сек)",
    "cfg.lbl_fmb": "Макс. размер сегмента seg (МБ)",
    "cfg.sec_quic": "QUIC / HTTP/3 (:443/udp) & Уведомления",
    "cfg.q_prot": "protect (Нативный HTTP/3 + TTL QUIC Decoy + фильтр сканеров)",
    "cfg.q_pass": "passthrough (Прямой пропуск UDP :443 + ядерный бан-щит)",
    "cfg.q_fb": "fast-fallback-tcp (Мгновенный ICMP откат на TCP/H2 за 0 мс)",
    "cfg.lbl_alcd": "Кулдаун (сек, >= 15)",
    "cfg.chk_althr": "Алерт при Индексе вмешательства = 2",
    "cfg.chk_alrst": "Алерт при волне поддельных TCP RST/FIN",
    "cfg.chk_alban": "Алерт при всплеске авто-банов сканеров",
    "cfg.btn_test_al": "Отправить тестовое уведомление",
    "cfg.btn_exp_yaml": "Экспорт YAML",
    "cfg.btn_apply": "Применить калибровку в RAM",
    "cfg.unsaved": "Есть несохранённые изменения калибровки",
    "cfg.btn_discard": "Отменить",
    "cfg.btn_apply_short": "Применить в RAM",
    "an.s1_title": "Ретроспективная аналитика и конструктор запросов ClickHouse",
    "an.btn_facets": "Обновить справочники",
    "an.btn_sync": "Запечатать и загрузить в CH",
    "an.kpi_hwm_sync": "HWM синхронизирован",
    "an.kpi_ingested": "Загружено в ClickHouse",
    "an.kpi_lag": "Очередь сегментов (Lag)",
    "an.kpi_mmdb": "Оффлайн базы .MMDB",
    "an.kpi_spool": "Локальный буфер ядра",
    "an.kpi_pb_mode": "Режим Playbook ↗",
    "an.tab_exp": "Срез и Дашборд",
    "an.tab_exp_sub": "Фильтры ClickHouse, таймлайн и 32 профиля",
    "an.tab_pb": "Playbook стратегий",
    "an.tab_pb_sub": "3-уровневый Cross-ASN Warm-Start, BGP & пины",
    "an.tab_pass": "Паспорта и журнал dec",
    "an.tab_pass_sub": "Форензика сессий и каузальные переключения",
    "an.s2_kicker": "02 · Query-Driven Filter Builder (0 фоновых запросов)",
    "an.s2_title": "Фильтры и быстрые сценарии расследования",
    "an.q_lbl": "Быстрые срезы:",
    "an.q_deg": "🔥 Проблемные ASN (сбои)",
    "an.q_frz": "🧊 Заморозки 16–24 КиБ (H7)",
    "an.q_rst": "⚡ Инжекции RST / FIN",
    "an.q_h14": "🧬 Детекторы H14–H18 (TTL/rwnd/ACK)",
    "an.q_cmp": "🏆 Сравнение 32 профилей",
    "an.q_scan": "🤖 Внешние сканеры (:443)",
    "an.period": "Период:",
    "an.p1h": "1 ЧАС",
    "an.p6h": "6 ЧАСОВ",
    "an.p24h": "24 ЧАСА",
    "an.p7d": "7 ДНЕЙ",
    "an.p30d": "30 ДНЕЙ",
    "an.pall": "ВСЁ ВРЕМЯ",
    "an.f_asn": "Оператор связи / ASN",
    "an.opt_all_asn": "Все операторы (любой ASN)",
    "an.f_cc": "Страна",
    "an.opt_all_cc": "Все страны",
    "an.f_sub": "Подсеть / IP клиента",
    "an.f_sni": "Целевой домен (SNI)",
    "an.f_os": "Клиентская ОС (TCP SYN)",
    "an.opt_all_os": "Все ОС",
    "an.f_strat": "Профиль шейпинга",
    "an.opt_all_strat": "Все 32 профиля (12 базовых + 4 якоря + 16 генеративных)",
    "an.f_scope": "Срез событий",
    "an.sc_clients": "Клиентские сессии (без внешних сканеров)",
    "an.sc_all": "Все события (клиенты + сканеры)",
    "an.sc_anom": "Только транспортные аномалии и сбои",
    "an.sc_scan": "Только внешние сканеры (:443)",
    "an.sc_h7": "Пороговые заморозки потока (byte_budget_freeze · H7)",
    "an.sc_h2": "Поддельные TCP RST (spoofed_rst · H2)",
    "an.sc_h6": "Поддельные TCP FIN (spoofed_fin · H6)",
    "an.sc_h3": "Post-ClientHello Blackhole (H3)",
    "an.sc_h4": "Стагнация SACK-дыры (hole_stall · H4)",
    "an.sc_h14": "Перелёт TTL-обманки IX/ECMP (H14)",
    "an.sc_h15": "Удушение TCP Window rwnd (H15)",
    "an.sc_h16": "Инъекция редиректа / MITM ACK>SND.NXT (H16)",
    "an.sc_h17": "Координированные зонды (H17)",
    "an.sc_h18": "Капельные TLS-сканеры (H18)",
    "an.sc_h21": "Транзитный сбой Fatal TLS Alert (H21)",
    "an.sc_h24": "Укороченные QUIC Initial сканеры (H24)",
    "pb.quic_auto": "QUIC: авто",
    "an.f_grp": "Группировка отчёта",
    "an.gb_asn": "По операторам связи (ASN)",
    "an.gb_strat": "По 32 профилям шейпинга",
    "an.gb_sub": "По клиентским подсетям (/24 и /48)",
    "an.gb_sni": "По целевым доменам (SNI)",
    "an.gb_os": "По клиентским ОС",
    "an.gb_tl": "По времени (почасовой ряд)",
    "an.gb_ttl": "По кластерам ΔTTL (RST/FIN)",
    "an.gb_sig": "По сигнатурам сканеров",
    "an.lim_lbl": "Паспортов в выдаче:",
    "an.btn_reset": "Сбросить фильтры",
    "an.btn_csv": "Экспорт CSV",
    "an.btn_jsonl": "Экспорт JSONL",
    "an.btn_run": "Выполнить запрос",
    "an.empty_title": "Запрос к ClickHouse ещё не выполнялся",
    "an.res_total": "Событий в выборке",
    "an.res_wr": "Успешность (Win-Rate)",
    "an.res_anom": "Аномалий в срезе",
    "an.res_net": "Охват сетей",
    "an.s3_title": "Визуальный дашборд аналитической выборки",
    "an.tl_title": "Динамика сессий, сбоев доставки и сканеров во времени",
    "an.leg_ok": "Успешно (OK)",
    "an.leg_fail": "Сбои",
    "an.leg_scan": "Сканеры",
    "an.top_title": "Топ сегментов среза и структура событий",
    "an.top_sub": "Клик по строке фильтрует срез",
    "an.s4_title": "Результаты группировки по выборке",
    "an.btn_exp_sub": "Раскрыть все подсети",
    "an.th_grp": "Срез / Оператор ASN",
    "an.th_cc": "Страна",
    "an.th_bgp": "Подсети / BGP-префикс",
    "an.th_tot": "Всего",
    "an.th_rtt": "RTT / Ретр.",
    "an.th_best": "Лучший профиль",
    "an.grp_empty": "Нет данных по выбранному фильтру",
    "an.vit_title": "Декодированные режимы транзита операторов и точки смены политики (HMM + Viterbi)",
    "an.vit_sub": "6-состояний лог-Витерби (поглощает одиночные радиопотери LTE)",
    "an.pat_title": "Кросс-ASN волны, паттерны и матрица 32 профилей на срезе",
    "an.mat_title": "Матрица 32 профилей на срезе",
    "an.mat_sub": "Только клиентские рукопожатия",
    "an.th_prof": "Профиль",
    "an.frz_title": "Пороги заморозки (H7) и кластеры ΔTTL",
    "an.frz_sub": "В рамках текущей выборки",
    "an.th_cls": "Классификация",
    "an.th_cnt": "Событий",
    "an.th_sip": "Пример IP",
    "an.dec_title": "Журнал переключений профилей оперативным рефлексом",
    "an.th_seq": "#Seq / Время",
    "an.th_sub_asn": "Подсеть / ASN",
    "an.th_trig": "Триггер",
    "an.th_trans": "Переключение",
    "an.th_veto": "Карантин (6ч) / Режимы",
    "an.dec_prompt": "Выполните запрос на вкладке «Срез и Дашборд» для загрузки решений",
    "an.pass_title": "Обогащённые паспорта сессий из ClickHouse (ASN и страна)",
    "an.th_ev": "Событие",
    "an.th_ip_asn": "IP / Оператор ASN",
    "an.th_ossni": "ОС / SNI / Профиль",
    "an.th_bytes": "Байт / Ретр.",
    "an.th_flags": "Флаги / Образец",
    "an.pass_prompt": "Выполните запрос на вкладке «Срез и Дашборд» для просмотра паспортов",
    "pb.s1_title": "Ансамбли стратегий по операторам и управление Zero-Alloc Int8 ML",
    "pb.btn_recalc": "Пересчитать рекомендации CH",
    "pb.btn_ml_push": "Обучить и залить Int8 ML",
    "pb.btn_apply": "Применить Playbook во Frontier",
    "pb.ml_kicker1": "Int8 Residual MLP (L1-кэш · < 120 нс)",
    "pb.ml_sub1": "0 Б аллокаций в пакетном тракте · 32 профиля + 6 MicroKnobs",
    "pb.ml_kicker2": "Adversarial ETC Mimicry Score",
    "pb.ml_sub2": "Естественность статистического профиля и защита от монокультуры",
    "pb.ml_kicker3": "Точки смены Viterbi & Ротации ансамблей",
    "pb.ml_sub3": "Отсечение устаревшей истории до change-point при L2-обучении",
    "pb.t3_kicker": "Уровень 3 · Cross-ASN Консенсус (новые AS)",
    "pb.t3_sub": "Стартовый профиль для ещё не виденных операторов",
    "pb.t2_kicker": "Уровень 2 · BGP Umbrella (блоки ISP)",
    "pb.t2_sub": "Новые /24 внутри известных операторов наследуют LPM-правило",
    "pb.t1_kicker": "Уровень 1 · Точные /24 & Ручные пины",
    "pb.t1_sub": "Приоритет LPM + каузальный граф эскалации S1–S12",
    "pb.sync_title": "Контур автосинхронизации Playbook",
    "pb.min_samp": "Мин. выборка",
    "pb.interval": "Интервал (сек)",
    "pb.btn_save_mode": "Сохранить режим",
    "pb.pin_title": "Ручной пин профиля для подсети / IP (приоритет №1)",
    "pb.btn_pin": "Закрепить пин",
    "pb.act_title": "Активный Playbook в ядре Frontier",
    "pb.btn_clear": "Очистить не-пины",
    "pb.th_type_ttl": "Тип / TTL",
    "pb.act_empty": "Активных правил Playbook нет (работает чистый UCB1)",
    "pb.rec_title": "Рекомендованные правила из ClickHouse (с затуханием по времени)",
    "pb.rec_hint": "Нажмите «Пересчитать рекомендации CH» для расчёта",
    "pb.th_tier_cidr": "Уровень / CIDR",
    "pb.th_carrier": "Страна · Оператор (ASN)",
    "pb.th_rec": "Рекомендация",
    "pb.th_mask": "Маска пула (12)",
    "pb.th_samples": "Выборка / Win-Rate",
    "pb.th_kstate": "Статус в ядре",
    "pb.rec_empty": "Рекомендации ещё не запрашивались",
    "lg.s1_title": "Журнал событий периметра, целостности сессий и аудита",
    "lg.cat_all": "Все",
    "lg.cat_ban": "Баны",
    "lg.cat_anom": "Аномалии",
    "lg.cat_audit": "Аудит",
    "lg.th_lvl": "Уровень",
    "lg.th_cat": "Категория",
    "lg.th_det": "Детали события",
    "lg.empty": "Ожидание событий...",
    "ym.sub": "Сформирован из текущих runtime-параметров узла (секреты API скрыты)",
    "ym.copy": "Копировать",
    "ym.close": "Закрыть",
  };

  const RU_HTML = {
    "sh.man_sub": "Мгновенное добавление в ядерные сеты <code>@ban_ips</code> и <code>@ban_cidrs</code> с сохранением на диск",
    "sh.wl_note": "<b>Защита от самоблокировки:</b> VPN-туннели <code>wg_*</code> (<code>10.0.0.0/8</code>), Tailscale (<code>100.64.0.0/10</code>), Docker (<code>172.16.0.0/12</code>), LAN и Loopback защищены аппаратным белым списком и не могут быть забанены.",
    "sh.ab_en": "Активный щит блокировок (<code>ban.enabled</code>)",
    "sh.ab_auto": "Автоматически банить сканеры и невалидные зонды (<code>auto_ban_enabled</code>)",
    "sh.ab_cgnat": "Двухфакторный иммунитет абонентов за мобильным CGNAT (<code>cgnat_immunity_enabled</code>)",
    "sh.ab_ttl": "Срок авто-бана (<code>1h</code>, <code>24h</code>, <code>7d</code>, <code>permanent</code>)",
    "sh.ab_win": "Окно страйков (<code>5m</code>, <code>10m</code>, <code>1h</code>)",
    "sh.sni_jump": "Маршрутизация защищаемых (<code>sni_domains</code>) и Fast-Path доменов (<code>bypass_sni_domains</code>) настраивается во вкладке <button type=\"button\" class=\"inline-link-btn\" data-jump-tab=\"params\">«Параметры → TLS SNI»</button>.",
    "sh.s4_title": "Активный бан-лист ядра (<code>@ban_ips</code> / <code>@ban_cidrs</code>)",
    "cfg.lbl_strategy": "Профиль сегментации (<code>strategy</code>)",
    "cfg.lbl_pool": "Пул активных профилей в <code>polymorphic</code> (<code>enabled_strategies</code>)",
    "cfg.chk_rand": "Рандомизация окон и границ сегментации (<code>randomize</code>)",
    "cfg.chk_sni": "Привязка разреза SACK к смещению TLS SNI (<code>sni_anchored_hole</code>)",
    "cfg.chk_2st": "Двухшаговый разрез ClientHello по SNI (<code>two_stage_split</code>)",
    "cfg.chk_sh": "Сегментация исходящего ServerHello (<code>desync_server_hello</code>)",
    "cfg.chk_bandit": "UCB1-обучение по /24 и /48 подсетям (<code>subnet_bandit</code>)",
    "cfg.chk_rst": "Фильтр поддельных TCP RST по дельте IP TTL (<code>drop_spoofed_rst</code> · H2)",
    "cfg.chk_fin": "Фильтр поддельных TCP FIN / TSopt (<code>drop_spoofed_fin</code> · H6)",
    "cfg.chk_cloak": "Изоляция активных сканеров по JA4 (<code>anti_prober_cloaking</code>)",
    "cfg.chk_replay": "Ловушка replay-зондов ClientHello.Random (<code>detect_replay_probes</code> · H8)",
    "cfg.chk_osm": "Кросс-валидатор OS/SYN ≠ TLS JA4 (<code>detect_os_mismatch</code> · H9)",
    "cfg.chk_rawsyn": "Детектор stateless-сканеров masscan/zmap по ΔTTL (<code>detect_stateless_syn_scanner</code> · H13)",
    "cfg.chk_decoy": "Авто-калиброванный контрольный сегмент TTL + PAWS (<code>ttl_paws_decoy</code>)",
    "cfg.chk_pace": "RTT-адаптивный микро-пейсинг исходящих сегментов (<code>micro_pacing_enabled</code> · H10)",
    "cfg.lbl_rst_ttl": "Порог дельты TTL для RST/FIN (<code>rst_ttl_delta_threshold</code>)",
    "cfg.lbl_snid": "Защищаемые домены шейпинга (<code>sni_domains</code>)",
    "cfg.lbl_bypd": "Домены прямого ядерного Fast-Path (<code>bypass_sni_domains</code>)",
    "cfg.sni_note": "Фильтр разрешённых корневых суффиксов SNI (<code>ban.allowed_sni_suffixes</code>) настраивается во вкладке <button type=\"button\" class=\"inline-link-btn\" data-jump-tab=\"shield\">«Защита»</button>.",
    "cfg.chk_for": "Запись форензик-паспортов сессий и решений рефлекса (<code>forensics.enabled</code>)",
    "cfg.lbl_qmode": "Режим UDP :443 / QUIC (<code>quic.mode</code>)",
    "cfg.chk_qdec": "Контрольная дейтаграмма TTL QUIC Long-Header (<code>quic.decoy_enabled</code>)",
    "cfg.chk_qbrk": "Авто-откат QUIC→TCP 0 мс при потере UDP (<code>smart_quic_circuit_breaker</code> · H11)",
    "cfg.chk_alerts": "Уведомления об аномалиях тракта и авто-банах (<code>alerts.enabled</code>)",
    "cfg.footer_note": "Горячее применение мгновенно обновляет параметры в RAM без разрыва активных соединений. Для сохранения на диск обновите <code>frontier.yaml</code> через экспорт YAML.",
    "an.empty_sub": "Фоновые аналитические запросы отключены по архитектуре. Выберите фильтры выше и нажмите <b>«Выполнить запрос»</b>.",
    "pb.sync_chk": "Включить <b>Auto-Sync</b> (регламентное обновление правил по статистике ClickHouse с сохранением ручных пинов и оставшегося TTL)",
    "ym.title": "Актуальный конфиг <code>frontier.yaml</code>",
  };

  const RU_PH = {
    "sh.ph_reason": "Сканер портов / неавторизованный зонд",
    "sh.ph_search": "Поиск по IP, CIDR, стране или причине...",
    "an.ph_sub": "Напр. 198.51.100.0/24",
    "an.ph_sni": "Все домены SNI",
    "pb.ph_cidr": "CIDR или IP (напр. 198.51.100.0/24)",
    "lg.ph_search": "Поиск по IP, подсети, стране, оператору или SNI...",
  };

  const RU_TITLE = {
    "hdr.yaml_title": "Сформировать готовый frontier.yaml",
    "hdr.pause_title": "Приостановить / возобновить автообновление телеметрии",
    "hdr.jwt_title": "Оставшееся время сессии JWT",
    "ov.leg_tip": "Клик — показать только эту серию · Cmd/Ctrl+Клик — мультивыбор",
    "cfg.ram_tip": "Параметры изменены в RAM на лету — экспортируйте YAML для сохранения в frontier.yaml",
    "an.tip_facets": "Подтянуть из ClickHouse актуальный список ASN, стран, SNI и ОС",
    "an.tip_sync": "Принудительно запечатать active.jsonl и сразу загрузить сегменты в ClickHouse",
    "an.tip_pb_card": "Нажмите, чтобы перейти во вкладку «Playbook стратегий»",
  };

  function captureEnglishDefaultsOnce() {
    if (captureEnglishDefaultsOnce._done) return;
    captureEnglishDefaultsOnce._done = true;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (!(k in EN_DOM_TEXT)) EN_DOM_TEXT[k] = el.textContent;
    });
    document.querySelectorAll("[data-i18n-html]").forEach((el) => {
      const k = el.getAttribute("data-i18n-html");
      if (!(k in EN_DOM_HTML)) EN_DOM_HTML[k] = el.innerHTML;
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const k = el.getAttribute("data-i18n-placeholder");
      if (!(k in EN_DOM_PH)) EN_DOM_PH[k] = el.getAttribute("placeholder") || "";
    });
    document.querySelectorAll("[data-i18n-title]").forEach((el) => {
      const k = el.getAttribute("data-i18n-title");
      if (!(k in EN_DOM_TITLE)) EN_DOM_TITLE[k] = el.getAttribute("title") || "";
    });
  }

  const ROLE_KEY = "frontier_web_role";
  let jwtToken = localStorage.getItem(TOKEN_KEY) || "";
  let jwtExp = Number(localStorage.getItem(EXP_KEY) || 0);
  let jwtUser = localStorage.getItem(USER_KEY) || "admin";
  let jwtRole = localStorage.getItem(ROLE_KEY) || "admin";
  let jwtAuth = "local";
  let sessionActive = Boolean(jwtToken);

  let paused = false;
  let maxPoints = 90;
  let logFilter = "ALL";
  let logSearch = "";
  let banSearch = "";
  let configLoadedOnce = false;
  let cfgDirty = false;
  let lastDashboard = null;
  let revealAllIps = false;
  const expandedKeys = new Set();

  function setCfgDirty(dirty) {
    cfgDirty = Boolean(dirty);
    $("cfg-sticky-bar")?.classList.toggle("hidden", !cfgDirty);
  }

  function armTwoStepConfirm(btn, confirmLabel = tr("Confirm?", "Подтвердить?")) {
    if (!btn) return true;
    if (btn.dataset.confirmArmed === "1") {
      clearTimeout(btn._confirmTimer);
      delete btn.dataset.confirmArmed;
      btn.classList.remove("btn-confirm-armed");
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
      }
      return true;
    }
    btn.dataset.origLabel = btn.textContent;
    btn.dataset.confirmArmed = "1";
    btn.textContent = confirmLabel;
    btn.classList.add("btn-confirm-armed");
    clearTimeout(btn._confirmTimer);
    btn._confirmTimer = setTimeout(() => {
      delete btn.dataset.confirmArmed;
      btn.classList.remove("btn-confirm-armed");
      if (btn.dataset.origLabel) {
        btn.textContent = btn.dataset.origLabel;
      }
    }, 3200);
    return false;
  }

  function isUserInteractingWithTables() {
    try {
      const sel = window.getSelection && window.getSelection();
      if (sel && String(sel.toString() || "").trim().length > 0) {
        return true;
      }
      if (
        document.querySelector(
          ".data-table tbody:hover, .xray-card:hover, [data-confirm-armed='1']"
        )
      ) {
        return true;
      }
    } catch (_) {}
    return false;
  }

  function isExpanded(key) {
    return revealAllIps || expandedKeys.has(key);
  }

  function countryFlag(cc) {
    if (!cc) return "";
    const u = String(cc).toUpperCase();
    if (u === "VPN") return "[VPN] ";
    if (u === "LAN" || u === "LO") return "[LAN] ";
    if (/^[A-Z]{2}$/.test(u)) {
      return (
        String.fromCodePoint(127397 + u.charCodeAt(0)) +
        String.fromCodePoint(127397 + u.charCodeAt(1)) +
        " "
      );
    }
    return "";
  }

  function lookupGeo(d, primary, fallback) {
    const map = (d && d.geoip) || {};
    return (primary && map[primary]) || (fallback && map[fallback]) || null;
  }

  const RU_SPECIAL_GEO = {
    "Internal Tunnel": "Внутренний туннель",
    "Container Network": "Контейнерная сеть",
    "Local Network": "Локальная сеть",
    "Reserved Subnet": "Служебная подсеть",
    "Local IPv6": "Локальная IPv6",
  };
  const ruRegionNames =
    typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function"
      ? new Intl.DisplayNames(["ru"], { type: "region" })
      : null;

  function localizeGeoFields(g) {
    if (!g) return { country: "", region: "" };
    if (currentLang !== "ru") {
      return { country: g.country || "", region: g.region || "" };
    }
    let country = RU_SPECIAL_GEO[g.country] || g.country || "";
    const cc = String(g.country_code || "").toUpperCase();
    if (/^[A-Z]{2}$/.test(cc) && ruRegionNames) {
      try {
        country = ruRegionNames.of(cc) || country;
      } catch (_) {}
    }
    const region = RU_SPECIAL_GEO[g.region] || g.region || "";
    return { country, region };
  }

  function fmtGeoText(g) {
    if (!g) return "";
    const lg = localizeGeoFields(g);
    const loc = [lg.country, lg.region].filter(Boolean).join(", ");
    const netTag = g.hosting ? "Hosting/VPS" : g.mobile ? "Mobile/CGNAT" : "";
    const prov = [g.provider || "", netTag].filter(Boolean).join(" · ");
    return [loc, prov].filter(Boolean).join(" · ");
  }

  function renderGeoSubline(d, primary, fallback) {
    const g = lookupGeo(d, primary, fallback);
    if (!g) return "";
    const flag = countryFlag(g.country_code);
    const lg = localizeGeoFields(g);
    const loc = [lg.country, lg.region].filter(Boolean).join(", ");
    const netTag = g.hosting ? " · Hosting/VPS" : g.mobile ? " · Mobile/CGNAT" : "";
    const prov = g.provider ? `<span class="geo-prov">${esc(g.provider)}${esc(netTag)}</span>` : "";
    const sep = loc && prov ? " · " : "";
    return `<span class="geo-meta">${esc(flag)}${esc(loc)}${sep}${prov}</span>`;
  }

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.add("hidden"), 3400);
  }

  function normalizeRbacRole(raw) {
    const r = String(raw || "").trim().toLowerCase();
    if (r === "admin" || r === "frontier-admin" || r === "frontier_admin" || r === "superadmin") {
      return "admin";
    }
    if (r === "editor" || r === "frontier-editor" || r === "frontier_editor" || r === "operator" || r === "frontier-operator") {
      return "editor";
    }
    if (r === "viewer" || r === "frontier-viewer" || r === "frontier_viewer" || r === "readonly" || r === "read-only" || r === "auditor") {
      return "viewer";
    }
    return "none";
  }

  function roleLevel(role) {
    return role === "admin" ? 3 : role === "editor" ? 2 : role === "viewer" ? 1 : 0;
  }

  function applyRbacPermissions(role) {
    const norm = normalizeRbacRole(role);
    const lvl = roleLevel(norm);
    document.body.setAttribute("data-role", norm);

    const roleTag = $("jwt-role-tag");
    if (roleTag) {
      roleTag.className = `jwt-role-tag role-${norm}`;
      roleTag.textContent =
        norm === "admin"
          ? tr("ADMIN", "АДМИН")
          : norm === "editor"
          ? tr("EDITOR", "РЕДАКТОР")
          : norm === "viewer"
          ? tr("VIEWER", "ПРОСМОТР")
          : tr("NO ROLE", "БЕЗ РОЛИ");
    }

    const canEdit = lvl >= 2;
    const isAdmin = lvl >= 3;

    // Editor-minimum forms & operational controls
    ["manual-ban-form", "autoban-form"].forEach((fid) => {
      const f = $(fid);
      if (!f) return;
      f.querySelectorAll("input, select, textarea, button").forEach((el) => {
        el.disabled = !canEdit;
      });
    });

    const cfgForm = $("config-form");
    if (cfgForm) {
      cfgForm.querySelectorAll("input, select, textarea, button").forEach((el) => {
        if (el.id === "btn-cfg-export-inline") {
          el.disabled = false;
        } else {
          el.disabled = !canEdit;
        }
      });
    }
    document.querySelectorAll(".preset-bar button").forEach((b) => {
      b.disabled = !canEdit;
    });

    [
      "btn-load-scanners",
      "btn-an-sync-now",
      "btn-ml-train-push",
      "btn-pb-apply-rec",
      "btn-pb-save-cfg",
      "pb-autosync-toggle",
      "pb-min-samples",
      "pb-sync-interval",
      "pb-pin-cidr",
      "pb-pin-strategy",
      "pb-pin-quic",
      "pb-pin-boost",
      "btn-pb-add-pin",
      "btn-pb-clear",
      "btn-cfg-discard",
      "btn-cfg-save-sticky",
    ].forEach((id) => {
      const el = $(id);
      if (el) el.disabled = !canEdit;
    });

    // Admin-only destructive & security-egress controls
    [
      "btn-purge-auto",
      "btn-reset-stats",
      "btn-test-alert",
      "cfg-forensics-enabled",
      "cfg-forensics-disk",
      "cfg-alerts-en",
      "cfg-tg-token",
      "cfg-tg-chat",
      "cfg-webhook-url",
      "cfg-alert-cd",
      "cfg-al-threat",
      "cfg-al-rst",
      "cfg-al-ban",
    ].forEach((id) => {
      const el = $(id);
      if (el) el.disabled = !isAdmin;
    });

    if (!canEdit) {
      setCfgDirty(false);
    }
  }

  function renderAuthBadge(authKind) {
    const tag = $("jwt-auth-tag");
    if (!tag) return;
    if (authKind === "oidc") {
      tag.classList.remove("hidden");
    } else {
      tag.classList.add("hidden");
    }
  }

  let sseSource = null;
  let sseConnected = false;

  function updateLiveIndicator() {
    const lbl = $("live-lbl");
    const txt = paused
      ? tr("Paused", "Пауза")
      : sseConnected
      ? "Live SSE"
      : "Live 2s";
    if (lbl) lbl.textContent = txt;
  }

  function closeSseStream() {
    sseConnected = false;
    if (sseSource) {
      try {
        sseSource.close();
      } catch (_) {}
      sseSource = null;
    }
    updateLiveIndicator();
  }

  function mergeTimeseriesWindow(prevTs, nextTs) {
    if (!Array.isArray(nextTs) || nextTs.length === 0) {
      return Array.isArray(prevTs) ? prevTs : [];
    }
    if (!Array.isArray(prevTs) || prevTs.length <= nextTs.length) {
      return nextTs;
    }
    const firstIncomingTs = Number(nextTs[0].ts_ms || 0);
    const kept = prevTs.filter((p) => Number(p.ts_ms || 0) < firstIncomingTs);
    const merged = kept.concat(nextTs);
    return merged.length > 1800 ? merged.slice(merged.length - 1800) : merged;
  }

  function connectSseStream() {
    closeSseStream();
    if (!sessionActive || paused || typeof EventSource === "undefined") return;
    try {
      const es = new EventSource(`/api/events/stream?points=${maxPoints}`);
      sseSource = es;
      es.onopen = () => {
        sseConnected = true;
        updateLiveIndicator();
      };
      es.addEventListener("dashboard", (ev) => {
        if (paused || !sessionActive) return;
        try {
          const data = JSON.parse(ev.data);
          if (lastDashboard && Array.isArray(lastDashboard.timeseries)) {
            data.timeseries = mergeTimeseriesWindow(lastDashboard.timeseries, data.timeseries);
          }
          sseConnected = true;
          updateLiveIndicator();
          renderDashboard(data, false);
        } catch (_) {}
      });
      es.onerror = () => {
        sseConnected = false;
        if (!sessionActive || paused || es.readyState === 2) {
          closeSseStream();
        } else {
          updateLiveIndicator();
        }
      };
    } catch (_) {
      sseConnected = false;
      updateLiveIndicator();
    }
  }

  function setLoggedOut() {
    closeSseStream();
    jwtToken = "";
    jwtExp = 0;
    jwtRole = "none";
    jwtAuth = "local";
    sessionActive = false;
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(EXP_KEY);
    localStorage.removeItem(ROLE_KEY);
    renderAuthBadge("local");
    $("app-shell").classList.add("hidden");
    $("no-access-screen")?.classList.add("hidden");
    $("login-screen").classList.remove("hidden");
  }

  function setLoggedIn(data) {
    sessionActive = true;
    if (data.token) {
      jwtToken = data.token;
      localStorage.setItem(TOKEN_KEY, jwtToken);
    }
    jwtExp = Number(data.expires_at || data.exp || 0);
    jwtUser = data.user || "admin";
    jwtRole = normalizeRbacRole(data.role || "admin");
    jwtAuth = data.auth || "local";
    localStorage.setItem(EXP_KEY, String(jwtExp));
    localStorage.setItem(USER_KEY, jwtUser);
    localStorage.setItem(ROLE_KEY, jwtRole);
    $("jwt-user").textContent = jwtUser;
    renderAuthBadge(jwtAuth);
    applyRbacPermissions(jwtRole);

    $("login-screen").classList.add("hidden");
    if (jwtRole === "none") {
      closeSseStream();
      $("app-shell").classList.add("hidden");
      if ($("noacc-user")) $("noacc-user").textContent = jwtUser;
      if ($("noacc-auth-tag")) {
        $("noacc-auth-tag").classList.toggle("hidden", jwtAuth !== "oidc");
      }
      $("no-access-screen")?.classList.remove("hidden");
      return;
    }

    $("no-access-screen")?.classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    connectSseStream();
  }

  async function loadAuthProviders() {
    try {
      const resp = await fetch("/api/auth/providers", { credentials: "same-origin" });
      if (!resp.ok) return;
      const meta = await resp.json();
      const oidcBox = $("oidc-login-box");
      const divider = $("oidc-divider");
      const form = $("login-form");
      const oidcEnabled = Boolean(meta.oidc && meta.oidc.enabled);
      const localEnabled = meta.local_enabled !== false;

      if (oidcEnabled) {
        const provider = (meta.oidc.provider_name || "").trim();
        lastOidcProviderName = provider;
        $("oidc-btn-label").textContent =
          !provider || provider.toUpperCase() === "OIDC"
            ? tr("Sign in with OIDC", "Войти по OIDC")
            : tr(`Sign in with ${provider}`, `Войти через ${provider}`);
        $("btn-oidc-login").setAttribute("href", meta.oidc.login_url || "/api/auth/oidc/login");
        oidcBox.classList.remove("hidden");
      } else {
        oidcBox.classList.add("hidden");
      }

      if (localEnabled) {
        form.classList.remove("hidden");
        if (divider) divider.classList.toggle("hidden", !oidcEnabled);
      } else {
        form.classList.add("hidden");
        if (divider) divider.classList.add("hidden");
      }
    } catch (_) {}
  }

  async function apiFetch(path, opts = {}) {
    const headers = Object.assign({ "X-Frontier-Web": "1" }, opts.headers || {});
    if (jwtToken) {
      headers["Authorization"] = `Bearer ${jwtToken}`;
    }
    const resp = await fetch(
      path,
      Object.assign({ credentials: "same-origin" }, opts, { headers })
    );
    if (resp.status === 401 && !path.startsWith("/api/auth/login")) {
      setLoggedOut();
      throw new Error(tr("Session expired, please sign in again", "Сессия истекла, войдите снова"));
    }
    return resp;
  }

  // Authentication
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = $("login-error");
    errEl.classList.add("hidden");
    const username = $("login-user").value.trim();
    const password = $("login-pass").value;

    try {
      const resp = await apiFetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const body = await resp.json();
      if (!resp.ok) {
        errEl.textContent = body.error || tr("Authentication failed", "Ошибка авторизации");
        errEl.classList.remove("hidden");
        return;
      }
      $("login-pass").value = "";
      setLoggedIn(body);
      configLoadedOnce = false;
      await refreshDashboard();
    } catch (err) {
      errEl.textContent = err.message || tr("Network error", "Ошибка сети");
      errEl.classList.remove("hidden");
    }
  });

  async function performLogout() {
    let rpLogoutUrl = "";
    try {
      const resp = await apiFetch("/api/auth/logout", { method: "POST" });
      if (resp.ok) {
        const body = await resp.json();
        rpLogoutUrl = body.logout_url || "";
      }
    } catch (_) {}
    setLoggedOut();
    if (rpLogoutUrl) {
      window.location.assign(rpLogoutUrl);
    }
  }

  $("btn-logout").addEventListener("click", performLogout);
  $("btn-noacc-logout")?.addEventListener("click", performLogout);

  function activateMainTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((b) => {
      const on = b.dataset.tab === tabName;
      b.classList.toggle("active", on);
      if (on && b.scrollIntoView) {
        b.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
      }
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "tab-" + tabName);
    });
    // Схема 6 стадий тракта видна только на вкладках Обзор и Рентген (P1-2)
    const showStrip = tabName === "overview" || tabName === "xray";
    $("signal-strip")?.classList.toggle("hidden", !showStrip);

    if (tabName === "overview" && lastDashboard) {
      renderDashboard(lastDashboard, true);
    } else if (tabName === "analytics") {
      onOpenAnalyticsTab();
    }
  }

  function activateAnalyticsSubtab(subName) {
    document.querySelectorAll("#an-subnav [data-an-subtab]").forEach((b) => {
      const on = b.dataset.anSubtab === subName;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    $("an-subpanel-explorer")?.classList.toggle("hidden", subName !== "explorer");
    $("an-subpanel-playbook")?.classList.toggle("hidden", subName !== "playbook");
    $("an-subpanel-passports")?.classList.toggle("hidden", subName !== "passports");
    if (subName === "explorer" && lastAnalyticsRes) {
      requestAnimationFrame(() => redrawAnalyticsDashboard());
    }
  }

  $("ankpi-pb-card")?.addEventListener("click", () => {
    activateAnalyticsSubtab("playbook");
    $("an-subnav")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });

  // Переключение вкладок
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => activateMainTab(btn.dataset.tab));
  });

  // Автоперерисовка Retina-осциллограмм при повороте смартфона / изменении ширины окна
  let resizeTimer = null;
  const onViewportResize = () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      if (lastDashboard && $("tab-overview").classList.contains("active")) {
        redrawOscillograms();
      } else if (lastAnalyticsRes && $("tab-analytics")?.classList.contains("active")) {
        redrawAnalyticsDashboard();
      }
    }, 90);
  };
  window.addEventListener("resize", onViewportResize, { passive: true });
  window.addEventListener("orientationchange", onViewportResize, { passive: true });

  // Диапазон графиков и пауза
  document.querySelectorAll(".range-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".range-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      maxPoints = Number(btn.dataset.points || 90);
      if (lastDashboard) {
        redrawOscillograms();
      }
      connectSseStream();
      refreshDashboard();
    });
  });

  $("btn-pause").addEventListener("click", () => {
    paused = !paused;
    $("btn-pause").classList.toggle("is-paused", paused);
    if (paused) {
      closeSseStream();
    } else {
      connectSseStream();
      if (lastDashboard) refreshDashboard();
    }
    updateLiveIndicator();
  });

  // Фильтры логов и банов
  document.querySelectorAll(".pill-filter").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".pill-filter").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      logFilter = btn.dataset.cat;
      if (lastDashboard) renderLogs(lastDashboard);
    });
  });

  $("log-search").addEventListener("input", (e) => {
    logSearch = e.target.value.trim().toLowerCase();
    if (lastDashboard) renderLogs(lastDashboard);
  });

  $("ban-search").addEventListener("input", (e) => {
    banSearch = e.target.value.trim().toLowerCase();
    if (lastDashboard) renderShield(lastDashboard);
  });

  $("btn-export-logs").addEventListener("click", () => {
    if (!lastDashboard) return;
    downloadJson(buildUnifiedLogs(lastDashboard), `frontier-logs-${Date.now()}.json`);
  });

  $("btn-export-bans").addEventListener("click", () => {
    if (!lastDashboard || !lastDashboard.bans) return;
    downloadJson(lastDashboard.bans.active_bans || [], `frontier-bans-${Date.now()}.json`);
  });

  function downloadJson(obj, filename) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  // Formatting
  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(sec || 0));
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    if (currentLang === "ru") {
      if (d > 0) return `${d}д ${h}ч`;
      if (h > 0) return `${h}ч ${m}м`;
      if (m > 0) return `${m}м ${s}с`;
      return `${s}с`;
    }
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }

  function fmtInt(n) {
    return Number(n || 0).toLocaleString(currentLang === "ru" ? "ru-RU" : "en-US");
  }

  function fmtTime(ms) {
    if (!ms) return "—";
    const d = new Date(ms);
    const now = new Date();
    const sameDay =
      d.getFullYear() === now.getFullYear() &&
      d.getMonth() === now.getMonth() &&
      d.getDate() === now.getDate();
    const t = d.toLocaleTimeString("en-GB", { hour12: false });
    if (sameDay) return t;
    const dd = String(d.getDate()).padStart(2, "0");
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    return currentLang === "ru" ? `${dd}.${mm} ${t}` : `${mm}-${dd} ${t}`;
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function isPrivateOrSystemTarget(t) {
    if (!t || t === "system" || t === "frontier" || t === "web" || t === "admin" || t === "—") return true;
    return (
      t.startsWith("10.") ||
      t.startsWith("127.") ||
      t.startsWith("192.168.") ||
      t.startsWith("100.64.") ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(t) ||
      t.startsWith("fe80:") ||
      t.startsWith("fc") ||
      t.startsWith("fd") ||
      t === "::1"
    );
  }

  // Quick ban / unban from tables
  async function quickBanTarget(target, ttlSecs = 86400, reason = "Operator quick-ban") {
    try {
      const resp = await apiFetch("/api/bans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target, ttl_secs: ttlSecs, reason }),
      });
      const out = await resp.json();
      if (!resp.ok) {
        showToast(tr("Ban rejected: ", "Отказ блокировки: ") + (out.error || resp.status));
        return;
      }
      showToast(tr(`Enforced in kernel: ${target}`, `Заблокировано в ядре: ${target}`));
      await refreshDashboard();
    } catch (e) {
      showToast(tr("Error: ", "Ошибка: ") + e.message);
    }
  }

  async function quickUnbanTarget(target) {
    try {
      const resp = await apiFetch("/api/bans/unban", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target }),
      });
      const out = await resp.json();
      if (!resp.ok) {
        showToast(tr("Unban failed: ", "Ошибка разбана: ") + (out.error || resp.status));
        return;
      }
      showToast(tr(`Ban removed: ${target}`, `Блокировка снята: ${target}`));
      await refreshDashboard();
    } catch (e) {
      showToast(tr("Error: ", "Ошибка: ") + e.message);
    }
  }

  // Click delegation
  document.addEventListener("click", (ev) => {
    const langBtn = ev.target.closest("[data-lang-toggle]");
    if (langBtn) {
      const next = currentLang === "en" ? "ru" : "en";
      try {
        localStorage.setItem(LANG_KEY, next);
      } catch (_) {}
      applyLocale(next);
      return;
    }
    const jumpTabBtn = ev.target.closest("[data-jump-tab]");
    if (jumpTabBtn) {
      activateMainTab(jumpTabBtn.getAttribute("data-jump-tab"));
      return;
    }
    const jumpAnSubBtn = ev.target.closest("[data-jump-an-sub]");
    if (jumpAnSubBtn) {
      const sub = jumpAnSubBtn.getAttribute("data-jump-an-sub") || "";
      activateMainTab("analytics");
      activateAnalyticsSubtab("explorer");
      if ($("an-f-subnet")) $("an-f-subnet").value = sub;
      if ($("an-f-groupby")) {
        $("an-f-groupby").value = "strategy";
        anAutoSwitchedGroupBy = true;
      }
      executeAnalyticsQuery();
      return;
    }
    const jumpPinBtn = ev.target.closest("[data-jump-pin-sub]");
    if (jumpPinBtn) {
      const sub = jumpPinBtn.getAttribute("data-jump-pin-sub") || "";
      const st = jumpPinBtn.getAttribute("data-jump-pin-strat") || "";
      activateMainTab("analytics");
      activateAnalyticsSubtab("playbook");
      if ($("pb-pin-cidr")) {
        $("pb-pin-cidr").value = sub;
        if (st && $("pb-pin-strategy")) $("pb-pin-strategy").value = st;
        $("pb-pin-cidr").focus();
      }
      showToast(
        tr(`Subnet ${sub} opened in Playbook for pinning`, `Подсеть ${sub} открыта в Playbook для закрепления`)
      );
      return;
    }
    const toggleAllBtn = ev.target.closest("[data-toggle-all-ips]");
    if (toggleAllBtn) {
      revealAllIps = !revealAllIps;
      if (!revealAllIps) expandedKeys.clear();
      document.querySelectorAll("[data-toggle-all-ips]").forEach((b) => {
        b.textContent = revealAllIps
          ? tr("Collapse to Subnets", "Свернуть в подсети")
          : tr("Expand All IPs", "Раскрыть все IP");
      });
      if (lastDashboard) renderDashboard(lastDashboard, true);
      return;
    }
    const toggleKeyBtn = ev.target.closest("[data-toggle-key]");
    if (toggleKeyBtn) {
      const k = toggleKeyBtn.getAttribute("data-toggle-key");
      if (expandedKeys.has(k)) {
        expandedKeys.delete(k);
      } else {
        expandedKeys.add(k);
      }
      if (lastDashboard) renderDashboard(lastDashboard, true);
      return;
    }
    const banBtn = ev.target.closest("[data-ban]");
    if (banBtn) {
      const target = banBtn.getAttribute("data-ban") || "";
      if (target.includes("/") && !armTwoStepConfirm(banBtn, tr("Ban /24?", "Бан /24?"))) {
        return;
      }
      const reason = banBtn.getAttribute("data-reason") || "Manual UI shield ban";
      quickBanTarget(target, 86400, reason);
      return;
    }
    const unbanBtn = ev.target.closest("[data-unban]");
    if (unbanBtn) {
      const target = unbanBtn.getAttribute("data-unban");
      quickUnbanTarget(target);
      return;
    }
    const codeEl = ev.target.closest(".data-table code, .xray-card code");
    if (
      codeEl &&
      !ev.target.closest("button") &&
      !(window.getSelection && String(window.getSelection().toString() || "").length > 0)
    ) {
      const txt = (codeEl.textContent || "").trim();
      if (txt && txt !== "—" && navigator.clipboard?.writeText) {
        navigator.clipboard
          .writeText(txt)
          .then(() => showToast(tr(`Copied: ${txt.slice(0, 48)}`, `Скопировано: ${txt.slice(0, 48)}`)))
          .catch(() => {});
      }
    }
  });

  // Manual ban form
  $("manual-ban-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = $("ban-target").value.trim();
    if (!target) {
      showToast(tr("Enter an IP or CIDR to block", "Укажите IP или CIDR для блокировки"));
      return;
    }
    const ttl = Number($("ban-ttl").value || 0);
    const reason = $("ban-reason").value.trim() || "Manual operator ban";
    const resp = await apiFetch("/api/bans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, ttl_secs: ttl, reason }),
    });
    const out = await resp.json();
    if (!resp.ok) {
      showToast(tr("Error: ", "Ошибка: ") + (out.error || resp.status));
      return;
    }
    $("ban-target").value = "";
    showToast(
      tr(`Added to kernel blocklist: ${out.count || 1}`, `Добавлено в бан-лист ядра: ${out.count || 1}`)
    );
    await refreshDashboard();
  });

  // Purge auto-bans
  $("btn-purge-auto").addEventListener("click", async (e) => {
    if (!armTwoStepConfirm(e.currentTarget, tr("Confirm purge?", "Подтвердить очистку?"))) {
      return;
    }
    const resp = await apiFetch("/api/bans/purge-auto", { method: "POST" });
    const out = await resp.json();
    if (resp.ok) {
      showToast(tr(`Purged auto-bans: ${out.purged ?? 0}`, `Снято авто-банов: ${out.purged ?? 0}`));
      await refreshDashboard(true);
    }
  });

  // 1-click load 23 global scanner CIDRs
  $("btn-load-scanners").addEventListener("click", async () => {
    try {
      const resp = await apiFetch("/api/bans/load-scanners", { method: "POST" });
      const out = await resp.json();
      if (!resp.ok) {
        showToast(tr("Error: ", "Ошибка: ") + (out.error || resp.status));
        return;
      }
      showToast(
        tr(
          `Scanner presets in @ban_cidrs: loaded ${out.loaded ?? 0} of ${out.total_presets ?? 23} CIDRs`,
          `Мировые сканеры в @ban_cidrs: добавлено ${out.loaded ?? 0} из ${out.total_presets ?? 23} CIDR`
        )
      );
      await refreshDashboard();
    } catch (e) {
      showToast(tr("Error: ", "Ошибка: ") + e.message);
    }
  });

  // Test alert delivery
  $("btn-test-alert").addEventListener("click", async () => {
    try {
      const resp = await apiFetch("/api/alerts/test", { method: "POST" });
      const out = await resp.json();
      if (!resp.ok) {
        showToast(tr("Alert delivery failed: ", "Уведомление не отправлено: ") + (out.error || resp.status));
        return;
      }
      showToast(tr("Test alert delivered successfully", "Тестовое уведомление успешно доставлено"));
    } catch (e) {
      showToast(tr("Error: ", "Ошибка: ") + e.message);
    }
  });

  // Auto-ban policy form
  $("autoban-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const suffixes = $("ab-suffixes")
      .value.split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const patch = {
      ban_enabled: $("ab-enabled").checked,
      auto_ban_enabled: $("ab-auto").checked,
      cgnat_immunity_enabled: $("ab-cgnat").checked,
      auto_ban_ttl: $("ab-ttl").value.trim() || "24h",
      strike_window: $("ab-window").value.trim() || "10m",
      non_tls_strikes: Number($("ab-nontls").value || 0),
      missing_sni_strikes: Number($("ab-nosni").value || 0),
      foreign_sni_strikes: Number($("ab-foreign").value || 0),
      syn_flood_strikes: Number($("ab-syn").value || 0),
      stateless_syn_strikes: $("ab-rawsyn") ? Number($("ab-rawsyn").value || 0) : 1,
      incomplete_ch_strikes: $("ab-drip") ? Number($("ab-drip").value || 0) : 4,
      allowed_sni_suffixes: suffixes,
    };
    const resp = await apiFetch("/api/config", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    const out = await resp.json();
    if (!resp.ok) {
      showToast(tr("Save error: ", "Ошибка сохранения: ") + (out.error || resp.status));
      return;
    }
    populateConfigForm(out);
    showToast(tr("Auto-ban policy hot-reloaded", "Политика авто-бана обновлена на лету"));
    await refreshDashboard();
  });

  // Пресеты калибровки
  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = btn.dataset.preset;
      if (p === "balanced") {
        $("cfg-strategy").value = "polymorphic";
        $("cfg-randomize").checked = true;
        $("cfg-sni-anchor").checked = true;
        $("cfg-two-stage").checked = true;
        $("cfg-desync-sh").checked = true;
        $("cfg-bandit").checked = true;
        $("cfg-drop-rst").checked = true;
        $("cfg-drop-fin").checked = true;
        $("cfg-anti-prober").checked = true;
        $("cfg-replay-trap").checked = true;
        $("cfg-os-mismatch").checked = true;
        $("cfg-ttl-paws").checked = true;
        $("cfg-micro-pace").checked = true;
        $("cfg-pace-min").value = 800;
        $("cfg-pace-max").value = 2200;
        $("cfg-quic-mode").value = "protect";
        $("cfg-quic-decoy").checked = true;
        $("cfg-quic-breaker").checked = true;
        $("cfg-synack-win").value = 24;
        $("cfg-synack-min").value = 14;
        $("cfg-synack-max").value = 42;
        $("cfg-ws-bytes").value = 65536;
        $("cfg-ws-pkts").value = 48;
      } else if (p === "ws_heavy") {
        $("cfg-strategy").value = "polymorphic";
        $("cfg-randomize").checked = true;
        $("cfg-sni-anchor").checked = true;
        $("cfg-two-stage").checked = true;
        $("cfg-desync-sh").checked = true;
        $("cfg-drop-fin").checked = true;
        $("cfg-anti-prober").checked = true;
        $("cfg-replay-trap").checked = true;
        $("cfg-os-mismatch").checked = true;
        $("cfg-ttl-paws").checked = true;
        $("cfg-micro-pace").checked = true;
        $("cfg-pace-min").value = 900;
        $("cfg-pace-max").value = 2400;
        $("cfg-quic-mode").value = "protect";
        $("cfg-quic-decoy").checked = true;
        $("cfg-quic-breaker").checked = true;
        $("cfg-synack-win").value = 20;
        $("cfg-synack-min").value = 12;
        $("cfg-synack-max").value = 36;
        $("cfg-ws-bytes").value = 131072;
        $("cfg-ws-pkts").value = 96;
      } else if (p === "guillotine") {
        $("cfg-strategy").value = "record-guillotine";
        $("cfg-randomize").checked = true;
        $("cfg-sni-anchor").checked = true;
        $("cfg-two-stage").checked = true;
        $("cfg-desync-sh").checked = true;
        $("cfg-bandit").checked = true;
        $("cfg-drop-rst").checked = true;
        $("cfg-drop-fin").checked = true;
        $("cfg-anti-prober").checked = true;
        $("cfg-replay-trap").checked = true;
        $("cfg-os-mismatch").checked = true;
        $("cfg-ttl-paws").checked = true;
        $("cfg-micro-pace").checked = true;
        $("cfg-pace-min").value = 450;
        $("cfg-pace-max").value = 1400;
        $("cfg-quic-mode").value = "protect";
        $("cfg-quic-decoy").checked = true;
        $("cfg-quic-breaker").checked = true;
        $("cfg-synack-win").value = 18;
        $("cfg-synack-min").value = 12;
        $("cfg-synack-max").value = 34;
        $("cfg-ws-bytes").value = 131072;
        $("cfg-ws-pkts").value = 96;
      } else if (p === "stealth") {
        $("cfg-strategy").value = "multi-slice";
        $("cfg-randomize").checked = true;
        $("cfg-sni-anchor").checked = true;
        $("cfg-two-stage").checked = true;
        $("cfg-desync-sh").checked = true;
        $("cfg-drop-fin").checked = true;
        $("cfg-anti-prober").checked = true;
        $("cfg-replay-trap").checked = true;
        $("cfg-os-mismatch").checked = true;
        $("cfg-ttl-paws").checked = true;
        $("cfg-micro-pace").checked = true;
        $("cfg-pace-min").value = 1000;
        $("cfg-pace-max").value = 2800;
        $("cfg-quic-mode").value = "protect";
        $("cfg-quic-decoy").checked = true;
        $("cfg-quic-breaker").checked = true;
        $("cfg-synack-win").value = 18;
        $("cfg-synack-min").value = 10;
        $("cfg-synack-max").value = 32;
        $("cfg-ws-bytes").value = 65536;
        $("cfg-ws-pkts").value = 56;
      }
      if (p === "balanced" || p === "ws_heavy" || p === "guillotine" || p === "stealth") {
        document.querySelectorAll("[data-enabled-strat]").forEach((cb) => {
          cb.checked = true;
        });
      }
      setCfgDirty(true);
      showToast(
        tr(
          "Preset loaded — click 'Apply in RAM' on the bottom bar",
          "Пресет загружен — нажмите «Применить в RAM» на нижней панели"
        )
      );
    });
  });

  $("config-form")?.addEventListener("input", () => setCfgDirty(true));
  $("config-form")?.addEventListener("change", () => setCfgDirty(true));

  $("btn-cfg-discard")?.addEventListener("click", () => {
    if (lastDashboard && lastDashboard.config) {
      populateConfigForm(lastDashboard.config);
      setCfgDirty(false);
      showToast(tr("Unsaved changes discarded", "Несохранённые изменения отменены"));
    }
  });

  $("btn-cfg-save-sticky")?.addEventListener("click", () => {
    $("config-form")?.requestSubmit();
  });

  $("btn-cfg-export-inline")?.addEventListener("click", () => {
    $("btn-export-yaml")?.click();
  });

  // Модальное окно экспорта frontier.yaml
  function generateYamlFromConfig(cfg) {
    if (!cfg) return "# Нет данных конфигурации";
    const list = (arr, indent = "    ") =>
      !arr || arr.length === 0 ? " []" : "\n" + arr.map((x) => `${indent}- "${x}"`).join("\n");
    const nfq = cfg.nfqueue || {};
    const tgt = cfg.targets || {};
    const syn = cfg.syn_limiter || {};
    const ban = cfg.ban || {};
    const d = cfg.desync || {};
    const h = cfg.heuristics || {};
    const q = cfg.quic || {};
    const fr = cfg.forensics || {};
    const al = cfg.alerts || {};
    const obs = cfg.observability || {};

    return `log_level: "${cfg.log_level || "info"}"

nfqueue:
  enabled: ${nfq.enabled !== false}
  queue_num: ${nfq.queue_num ?? 200}
  max_queue_len: ${nfq.max_queue_len ?? 4096}
  netlink_rcvbuf_bytes: ${nfq.netlink_rcvbuf_bytes ?? 4194304}
  fail_open: ${nfq.fail_open !== false}
  fwmark: 0x${Number(nfq.fwmark ?? 0x40000000).toString(16)}
  ct_bypass_mark: 0x${Number(nfq.ct_bypass_mark ?? 0x40000).toString(16)}
  packet_ceiling: ${nfq.packet_ceiling ?? 256}
  auto_nft: ${nfq.auto_nft !== false}
  table_name: "${nfq.table_name || "frontier"}"

targets:
  ips:${list(tgt.ips)}
  ports:
    - ${(tgt.ports && tgt.ports[0]) || 443}
  internal_bypass_cidrs:${list(tgt.internal_bypass_cidrs)}
  exclude_ifaces:${list(tgt.exclude_ifaces)}
  include_local_hooks: ${tgt.include_local_hooks !== false}

syn_limiter:
  enabled: ${syn.enabled !== false}
  rate_per_minute: ${syn.rate_per_minute ?? 300}
  burst: ${syn.burst ?? 60}
  entry_timeout: "${syn.entry_timeout || "1m"}"
  exclude_cidrs:${list(syn.exclude_cidrs)}
  block_cidrs:${list(syn.block_cidrs)}

ban:
  enabled: ${ban.enabled !== false}
  auto_ban_enabled: ${ban.auto_ban_enabled !== false}
  auto_ban_ttl: "${ban.auto_ban_ttl || "24h"}"
  strike_window: "${ban.strike_window || "10m"}"
  non_tls_strikes: ${ban.non_tls_strikes ?? 2}
  missing_sni_strikes: ${ban.missing_sni_strikes ?? 3}
  foreign_sni_strikes: ${ban.foreign_sni_strikes ?? 3}
  syn_flood_strikes: ${ban.syn_flood_strikes ?? 3}
  stateless_syn_strikes: ${ban.stateless_syn_strikes ?? 1}
  incomplete_ch_strikes: ${ban.incomplete_ch_strikes ?? 4}
  allowed_sni_suffixes:${list(ban.allowed_sni_suffixes)}
  whitelist_cidrs:${list(ban.whitelist_cidrs)}
  persist_path: "${ban.persist_path || "/var/lib/frontier/bans.json"}"
  cgnat_immunity_enabled: ${ban.cgnat_immunity_enabled !== false}
  cgnat_immunity_ttl: "${ban.cgnat_immunity_ttl || "4h"}"

desync:
  sni_domains:${list(d.sni_domains)}
  bypass_sni_domains:${list(d.bypass_sni_domains)}
  anti_prober_cloaking: ${d.anti_prober_cloaking !== false}
  ttl_paws_decoy: ${d.ttl_paws_decoy !== false}
  micro_pacing_enabled: ${d.micro_pacing_enabled !== false}
  micro_pace_min_us: ${d.micro_pace_min_us ?? 800}
  micro_pace_max_us: ${d.micro_pace_max_us ?? 2200}
  randomize: ${!!d.randomize}
  strategy: "${d.strategy || "polymorphic"}"
  enabled_strategies:${list(
    Array.isArray(d.enabled_strategies) && d.enabled_strategies.length > 0
      ? d.enabled_strategies
      : [
          "single_hole",
          "disorder_reverse",
          "dual_hole",
          "multi_slice",
          "record_guillotine",
          "paced_checkerboard",
          "paws_teardown",
          "window_cascade",
          "decoy_free_microslice",
          "ccs_ack_gate",
          "jitter_frame_morph",
          "inorder_record_step",
        ]
  )}
  synack_window: ${d.synack_window ?? 24}
  synack_window_min: ${d.synack_window_min ?? 14}
  synack_window_max: ${d.synack_window_max ?? 42}
  two_stage_split: ${d.two_stage_split !== false}
  desync_server_hello: ${d.desync_server_hello !== false}
  outbound_shaping_bytes: ${d.outbound_shaping_bytes ?? 65536}
  outbound_shaping_packets: ${d.outbound_shaping_packets ?? 48}
  outbound_split_min_payload: ${d.outbound_split_min_payload ?? 160}
  long_session_drift_enabled: ${d.long_session_drift_enabled !== false}
  outbound_shaping_ttl: "${d.outbound_shaping_ttl || "60s"}"
  clamped_ack_window: ${d.clamped_ack_window ?? 2}
  clamped_ack_window_min: ${d.clamped_ack_window_min ?? 1}
  clamped_ack_window_max: ${d.clamped_ack_window_max ?? 4}
  hole_start: ${d.hole_start ?? 100}
  hole_end: ${d.hole_end ?? 200}
  sni_anchored_hole: ${!!d.sni_anchored_hole}
  flow_ttl: "${d.flow_ttl || "15s"}"
  rst_guard_ttl: "${d.rst_guard_ttl || "1h"}"
  max_flows: ${d.max_flows ?? 65536}

heuristics:
  enabled: ${h.enabled !== false}
  drop_spoofed_rst: ${!!h.drop_spoofed_rst}
  drop_spoofed_fin: ${h.drop_spoofed_fin !== false}
  rst_ttl_delta_threshold: ${h.rst_ttl_delta_threshold ?? 5}
  detect_replay_probes: ${h.detect_replay_probes !== false}
  detect_os_mismatch: ${h.detect_os_mismatch !== false}
  detect_stateless_syn_scanner: ${h.detect_stateless_syn_scanner !== false}
  smart_quic_circuit_breaker: ${h.smart_quic_circuit_breaker !== false}
  subnet_bandit: ${!!h.subnet_bandit}
  persist_path: "${h.persist_path || "/var/lib/frontier/reflex-state.json"}"
  playbook_path: "${h.playbook_path || "/var/lib/frontier/playbook.json"}"

quic:
  mode: "${q.mode || "protect"}"
  decoy_enabled: ${q.decoy_enabled !== false}

forensics:
  enabled: ${fr.enabled !== false}
  dir: "${fr.dir || "/var/lib/frontier/forensics"}"
  decisions_dir: "${fr.decisions_dir || "/var/lib/frontier/decisions"}"
  max_disk_mb: ${fr.max_disk_mb ?? 256}
  max_files: ${fr.max_files ?? 288}
  ok_sample_rate: ${fr.ok_sample_rate ?? 1}
  flush_interval_ms: ${fr.flush_interval_ms ?? 2000}
  segment_rotate_secs: ${fr.segment_rotate_secs ?? 300}
  segment_max_mb: ${fr.segment_max_mb ?? 16}

alerts:
  enabled: ${!!al.enabled}
  telegram_bot_token: ${al.telegram_bot_token ? '"<PRESERVE_TELEGRAM_BOT_TOKEN>"' : "null"}
  telegram_chat_id: ${al.telegram_chat_id ? `"${al.telegram_chat_id}"` : "null"}
  webhook_url: ${al.webhook_url ? `"${al.webhook_url}"` : "null"}
  cooldown_secs: ${al.cooldown_secs ?? 120}
  alert_on_threat: ${al.alert_on_threat !== false}
  alert_on_rst_wave: ${al.alert_on_rst_wave !== false}
  alert_on_autoban: ${al.alert_on_autoban !== false}

observability:
  enabled: true
  listen: "${obs.listen || "0.0.0.0:9104"}"
  api_token: "<PRESERVE_EXISTING_API_TOKEN>"
  cors_origin: "${obs.cors_origin || "*"}"
`;
  }

  $("btn-export-yaml").addEventListener("click", () => {
    $("yaml-preview").textContent = generateYamlFromConfig(lastDashboard && lastDashboard.config);
    $("yaml-modal").classList.remove("hidden");
  });

  $("btn-close-yaml").addEventListener("click", () => {
    $("yaml-modal").classList.add("hidden");
  });

  $("btn-copy-yaml").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("yaml-preview").textContent);
      showToast(tr("YAML copied to clipboard", "YAML скопирован в буфер обмена"));
    } catch (_) {
      showToast(tr("Select text manually to copy", "Выделите текст вручную для копирования"));
    }
  });

  const CHART_SERIES = {
    packets: [
      { key: "inbound_pps", labelEn: "Inbound pkt/s", labelRu: "Входящие pkt/s", label: "Inbound pkt/s", color: "#c9c9d0", fill: "rgba(201,201,208,0.08)" },
      { key: "altered_pps", labelEn: "Shaped pkt/s", labelRu: "Шейпинг pkt/s", label: "Shaped pkt/s", color: "#c8a468", fill: "rgba(200,164,104,0.14)" },
      { key: "bypass_pps", labelEn: "Fast-Path /s", labelRu: "Fast-Path /s", label: "Fast-Path /s", color: "#82c49c", fill: "rgba(130,196,156,0.10)" },
    ],
    syn: [
      { key: "desync_pm", labelEn: "Shaped / min", labelRu: "Шейпинг / мин", label: "Shaped / min", color: "#e5ca97", fill: "rgba(229,202,151,0.13)" },
      { key: "syn_drops_pps", labelEn: "SYN drops / s", labelRu: "SYN drops / с", label: "SYN drops / s", color: "#d8a35c", fill: "rgba(216,163,92,0.11)" },
      { key: "ban_drops_pps", labelEn: "Ban drops / s", labelRu: "Ban drops / с", label: "Ban drops / s", color: "#d16868", fill: "rgba(209,104,104,0.14)" },
    ],
    an_timeline: [
      { key: "ok", labelEn: "Success (OK)", labelRu: "Успешно (OK)", label: "Success (OK)", color: "#82c49c", fill: "rgba(130,196,156,0.16)" },
      { key: "fail", labelEn: "Failures", labelRu: "Сбои", label: "Failures", color: "#d16868", fill: "rgba(209,104,104,0.22)" },
      { key: "scanners", labelEn: "Scanners", labelRu: "Сканеры", label: "Scanners", color: "#d8a35c", fill: "rgba(216,163,92,0.16)" },
    ],
  };

  function syncChartSeriesLabels() {
    Object.values(CHART_SERIES).forEach((arr) => {
      arr.forEach((s) => {
        s.label = currentLang === "ru" ? s.labelRu : s.labelEn;
      });
    });
  }
  syncChartSeriesLabels();

  const chartVisible = {
    packets: new Set(CHART_SERIES.packets.map((s) => s.key)),
    syn: new Set(CHART_SERIES.syn.map((s) => s.key)),
    an_timeline: new Set(CHART_SERIES.an_timeline.map((s) => s.key)),
  };

  let lastAnalyticsRes = null;
  let anRevealAllSubnets = false;
  const anExpandedGroups = new Set();

  function syncLegendButtons(chartKey) {
    const allKeys = CHART_SERIES[chartKey].map((s) => s.key);
    const vis = chartVisible[chartKey];
    const isSoloMode = vis.size === 1 && allKeys.length > 1;
    document.querySelectorAll(`.legend-btn[data-chart="${chartKey}"]`).forEach((btn) => {
      const k = btn.getAttribute("data-series");
      const on = vis.has(k);
      btn.classList.toggle("is-off", !on);
      btn.classList.toggle("is-solo", on && isSoloMode);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }

  function redrawOscillograms() {
    if (!lastDashboard) return;
    const ts = lastDashboard.timeseries || [];
    syncLegendButtons("packets");
    syncLegendButtons("syn");
    drawChart(
      "chart-packets",
      "tip-packets",
      ts,
      CHART_SERIES.packets.filter((s) => chartVisible.packets.has(s.key))
    );
    drawChart(
      "chart-syn",
      "tip-syn",
      ts,
      CHART_SERIES.syn.filter((s) => chartVisible.syn.has(s.key))
    );
  }

  document.addEventListener("click", (ev) => {
    const legBtn = ev.target.closest(".legend-btn[data-chart][data-series]");
    if (!legBtn) return;
    const chartKey = legBtn.getAttribute("data-chart");
    const seriesKey = legBtn.getAttribute("data-series");
    const defs = CHART_SERIES[chartKey];
    if (!defs) return;
    const allKeys = defs.map((s) => s.key);
    const vis = chartVisible[chartKey];

    if (ev.metaKey || ev.ctrlKey || ev.shiftKey) {
      // Grafana Cmd/Ctrl/Shift + Click: мультивыбор серий
      if (vis.has(seriesKey)) {
        vis.delete(seriesKey);
        if (vis.size === 0) {
          allKeys.forEach((k) => vis.add(k));
        }
      } else {
        vis.add(seriesKey);
      }
    } else {
      // Grafana Click: изолировать (solo) выбранную серию; повторный клик возвращает все
      if (vis.size === 1 && vis.has(seriesKey)) {
        allKeys.forEach((k) => vis.add(k));
      } else {
        vis.clear();
        vis.add(seriesKey);
      }
    }
    if (chartKey === "an_timeline") {
      redrawAnalyticsDashboard();
    } else {
      redrawOscillograms();
    }
  });

  // Canvas осциллограф в тёмной OLED-палитре (истинная шкала реального времени [tEnd - windowMs .. tEnd])
  function drawChart(canvasId, tipId, rawPoints, seriesDefs) {
    const canvas = $(canvasId);
    if (!canvas) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const w = Math.max(260, rect.width - 12);
    const h = Math.max(160, rect.height - 12);
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    const padL = 46, padR = 12, padT = 12, padB = 22;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;

    const windowMs = Math.max(20000, Number(maxPoints || 90) * 2000);
    const tEnd =
      Array.isArray(rawPoints) && rawPoints.length > 0
        ? Number(rawPoints[rawPoints.length - 1].ts_ms || Date.now())
        : Date.now();
    const tStart = tEnd - windowMs;
    const points = Array.isArray(rawPoints)
      ? rawPoints.filter((pt) => Number(pt.ts_ms || 0) >= tStart - 2500)
      : [];

    let maxVal = 1;
    for (const pt of points) {
      for (const s of seriesDefs) {
        const v = Number(pt[s.key] || 0);
        if (v > maxVal) maxVal = v;
      }
    }
    maxVal = maxVal * 1.14;

    ctx.strokeStyle = "rgba(255, 255, 255, 0.06)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#7c7c86";
    ctx.font = "10.5px ui-monospace, monospace";
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();
      const val = maxVal * (1 - i / 4);
      ctx.fillText(val >= 10 ? Math.round(val).toString() : val.toFixed(1), 4, y + 3);
    }

    const xAtTs = (ts) => padL + Math.max(0, Math.min(1, (ts - tStart) / windowMs)) * plotW;
    const yAt = (val) => padT + plotH - (Math.min(val, maxVal) / maxVal) * plotH;

    // Метки оси X строго по реальному временному окну (3 мин / 15 мин / 1 час)
    const tickTimestamps = [tStart, tStart + Math.floor(windowMs / 2), tEnd];
    tickTimestamps.forEach((tickTs, idx) => {
      const x = xAtTs(tickTs);
      const lblX =
        idx === 0
          ? padL
          : idx === tickTimestamps.length - 1
          ? Math.max(padL, w - padR - 54)
          : Math.min(w - 62, Math.max(padL, x - 27));
      ctx.fillStyle = "#7c7c86";
      ctx.fillText(fmtTime(tickTs), lblX, h - 5);
    });

    if (points.length < 2) {
      ctx.fillStyle = "#7c7c86";
      ctx.fillText(tr("Calibrating oscilloscope...", "Калибровка осциллографа..."), padL + 18, padT + plotH / 2);
      return;
    }

    // Разбиваем точки на непрерывные сегменты (разрыв > 15 сек при рестарте не рисует фейковую диагональ)
    const runs = [];
    let curRun = [];
    for (const pt of points) {
      if (curRun.length > 0 && pt.ts_ms - curRun[curRun.length - 1].ts_ms > 15000) {
        if (curRun.length > 0) runs.push(curRun);
        curRun = [pt];
      } else {
        curRun.push(pt);
      }
    }
    if (curRun.length > 0) runs.push(curRun);

    // Если сборщик запущен позже начала окна (например, на 15 мин / 1 час), отмечаем старт сбора тонким пунктиром
    if (points[0].ts_ms > tStart + 6000) {
      const xStartData = xAtTs(points[0].ts_ms);
      ctx.save();
      ctx.strokeStyle = "rgba(200, 164, 104, 0.22)";
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(xStartData, padT);
      ctx.lineTo(xStartData, padT + plotH);
      ctx.stroke();
      ctx.restore();
    }

    for (const s of seriesDefs) {
      for (const run of runs) {
        if (run.length === 1) {
          const x = xAtTs(run[0].ts_ms);
          const y = yAt(Number(run[0][s.key] || 0));
          ctx.fillStyle = s.color;
          ctx.beginPath();
          ctx.arc(x, y, 2.2, 0, Math.PI * 2);
          ctx.fill();
          continue;
        }
        ctx.beginPath();
        run.forEach((pt, idx) => {
          const x = xAtTs(pt.ts_ms);
          const y = yAt(Number(pt[s.key] || 0));
          if (idx === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        });
        ctx.strokeStyle = s.color;
        ctx.lineWidth = 1.75;
        ctx.stroke();

        ctx.lineTo(xAtTs(run[run.length - 1].ts_ms), padT + plotH);
        ctx.lineTo(xAtTs(run[0].ts_ms), padT + plotH);
        ctx.closePath();
        ctx.fillStyle = s.fill;
        ctx.fill();
      }
    }

    const tip = $(tipId);
    const maxSnapDistMs = Math.max(10000, windowMs * 0.035);
    const showTipAtClientX = (clientX) => {
      const r = canvas.getBoundingClientRect();
      const mx = clientX - r.left;
      if (mx < padL - 6 || mx > w - padR + 6) {
        tip.classList.add("hidden");
        return;
      }
      const clampedX = Math.min(w - padR, Math.max(padL, mx));
      const ratio = (clampedX - padL) / Math.max(1, plotW);
      const hoverTs = tStart + ratio * windowMs;
      let bestPt = points[0];
      let bestDist = Math.abs(bestPt.ts_ms - hoverTs);
      for (let i = 1; i < points.length; i++) {
        const d = Math.abs(points[i].ts_ms - hoverTs);
        if (d < bestDist) {
          bestDist = d;
          bestPt = points[i];
        }
      }
      if (bestDist > maxSnapDistMs) {
        tip.classList.add("hidden");
        return;
      }
      tip.innerHTML =
        `<div style="color:#e5ca97;margin-bottom:3px"><b>${fmtTime(bestPt.ts_ms)}</b></div>` +
        seriesDefs
          .map((s) => `<div style="color:${s.color}">${s.label}: ${bestPt[s.key] ?? 0}</div>`)
          .join("");
      tip.classList.remove("hidden");
      const tipW = tip.offsetWidth || 165;
      const desiredLeft = mx + 12 + tipW > w ? mx - tipW - 10 : mx + 12;
      tip.style.left = Math.min(Math.max(6, w - tipW - 6), Math.max(6, desiredLeft)) + "px";
      tip.style.top = "10px";
    };

    canvas.onmousemove = (ev) => showTipAtClientX(ev.clientX);
    canvas.onmouseleave = () => tip.classList.add("hidden");
    canvas.ontouchstart = (ev) => {
      if (ev.touches && ev.touches[0]) {
        clearTimeout(canvas._touchHideTimer);
        showTipAtClientX(ev.touches[0].clientX);
      }
    };
    canvas.ontouchmove = (ev) => {
      if (ev.touches && ev.touches[0]) {
        showTipAtClientX(ev.touches[0].clientX);
      }
    };
    canvas.ontouchend = () => {
      clearTimeout(canvas._touchHideTimer);
      canvas._touchHideTimer = setTimeout(() => tip.classList.add("hidden"), 1800);
    };
  }

  function populateConfigForm(cfg) {
    if (!cfg || !cfg.desync) return;
    $("cfg-strategy").value = cfg.desync.strategy || "polymorphic";
    const enabledSet = new Set(
      (Array.isArray(cfg.desync.enabled_strategies) && cfg.desync.enabled_strategies.length > 0
        ? cfg.desync.enabled_strategies
        : [
            "single_hole",
            "disorder_reverse",
            "dual_hole",
            "multi_slice",
            "record_guillotine",
            "paced_checkerboard",
            "paws_teardown",
            "window_cascade",
            "decoy_free_microslice",
            "ccs_ack_gate",
            "jitter_frame_morph",
            "inorder_record_step",
          ]
      ).map((s) => String(s).replace(/-/g, "_"))
    );
    document.querySelectorAll("[data-enabled-strat]").forEach((cb) => {
      cb.checked = enabledSet.has(cb.dataset.enabledStrat);
    });
    $("cfg-randomize").checked = !!cfg.desync.randomize;
    $("cfg-sni-anchor").checked = !!cfg.desync.sni_anchored_hole;
    $("cfg-two-stage").checked = cfg.desync.two_stage_split !== false;
    $("cfg-desync-sh").checked = cfg.desync.desync_server_hello !== false;
    const h = cfg.heuristics || {};
    $("cfg-bandit").checked = !!h.subnet_bandit;
    $("cfg-drop-rst").checked = !!h.drop_spoofed_rst;
    $("cfg-drop-fin").checked = h.drop_spoofed_fin !== false;
    $("cfg-anti-prober").checked = cfg.desync.anti_prober_cloaking !== false;
    $("cfg-replay-trap").checked = h.detect_replay_probes !== false;
    $("cfg-os-mismatch").checked = h.detect_os_mismatch !== false;
    if ($("cfg-stateless-syn")) {
      $("cfg-stateless-syn").checked = h.detect_stateless_syn_scanner !== false;
    }
    $("cfg-ttl-paws").checked = cfg.desync.ttl_paws_decoy !== false;
    $("cfg-micro-pace").checked = cfg.desync.micro_pacing_enabled !== false;
    $("cfg-pace-min").value = cfg.desync.micro_pace_min_us ?? 800;
    $("cfg-pace-max").value = cfg.desync.micro_pace_max_us ?? 2200;
    $("cfg-rst-ttl").value = h.rst_ttl_delta_threshold ?? 5;

    $("cfg-synack-win").value = cfg.desync.synack_window ?? 24;
    $("cfg-ack-win").value = cfg.desync.clamped_ack_window ?? 2;
    $("cfg-synack-min").value = cfg.desync.synack_window_min ?? 14;
    $("cfg-synack-max").value = cfg.desync.synack_window_max ?? 42;
    $("cfg-ack-min").value = cfg.desync.clamped_ack_window_min ?? 1;
    $("cfg-ack-max").value = cfg.desync.clamped_ack_window_max ?? 4;
    $("cfg-hole-start").value = cfg.desync.hole_start ?? 100;
    $("cfg-hole-end").value = cfg.desync.hole_end ?? 200;
    $("cfg-ws-bytes").value = cfg.desync.outbound_shaping_bytes ?? 65536;
    $("cfg-ws-pkts").value = cfg.desync.outbound_shaping_packets ?? 48;
    if ($("cfg-long-session-drift")) {
      $("cfg-long-session-drift").checked = cfg.desync.long_session_drift_enabled !== false;
    }

    $("cfg-sni-domains").value = (cfg.desync.sni_domains || []).join("\n");
    $("cfg-bypass-domains").value = (cfg.desync.bypass_sni_domains || []).join("\n");

    const q = cfg.quic || {};
    $("cfg-quic-mode").value = q.mode || "protect";
    $("cfg-quic-decoy").checked = q.decoy_enabled !== false;
    $("cfg-quic-breaker").checked = h.smart_quic_circuit_breaker !== false;

    const al = cfg.alerts || {};
    $("cfg-alerts-en").checked = !!al.enabled;
    $("cfg-tg-token").value = al.telegram_bot_token || "";
    $("cfg-tg-chat").value = al.telegram_chat_id || "";
    $("cfg-webhook-url").value = al.webhook_url || "";
    $("cfg-alert-cd").value = al.cooldown_secs ?? 120;
    $("cfg-al-threat").checked = al.alert_on_threat !== false;
    $("cfg-al-rst").checked = al.alert_on_rst_wave !== false;
    $("cfg-al-ban").checked = al.alert_on_autoban !== false;

    const fr = cfg.forensics || {};
    if ($("cfg-forensics-enabled")) {
      $("cfg-forensics-enabled").checked = fr.enabled !== false;
      $("cfg-forensics-disk").value = fr.max_disk_mb ?? 256;
      $("cfg-forensics-sample").value = fr.ok_sample_rate ?? 1;
      if ($("cfg-forensics-rotate")) $("cfg-forensics-rotate").value = fr.segment_rotate_secs ?? 300;
      if ($("cfg-forensics-seg-mb")) $("cfg-forensics-seg-mb").value = fr.segment_max_mb ?? 16;
    }

    const ban = cfg.ban || {};
    $("ab-enabled").checked = ban.enabled !== false;
    $("ab-auto").checked = ban.auto_ban_enabled !== false;
    $("ab-cgnat").checked = ban.cgnat_immunity_enabled !== false;
    $("ab-ttl").value = ban.auto_ban_ttl || "24h";
    $("ab-window").value = ban.strike_window || "10m";
    $("ab-nontls").value = ban.non_tls_strikes ?? 2;
    $("ab-nosni").value = ban.missing_sni_strikes ?? 3;
    $("ab-foreign").value = ban.foreign_sni_strikes ?? 3;
    $("ab-syn").value = ban.syn_flood_strikes ?? 3;
    if ($("ab-rawsyn")) $("ab-rawsyn").value = ban.stateless_syn_strikes ?? 1;
    if ($("ab-drip")) $("ab-drip").value = ban.incomplete_ch_strikes ?? 4;
    $("ab-suffixes").value = (ban.allowed_sni_suffixes || ["example.com"]).join(", ");
    setCfgDirty(false);
  }

  $("btn-reload-cfg").addEventListener("click", () => {
    if (lastDashboard && lastDashboard.config) {
      populateConfigForm(lastDashboard.config);
      showToast(tr("Configuration synchronized with node", "Параметры синхронизированы с узлом"));
    }
  });

  $("config-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const parseLines = (id) =>
      $(id)
        .value.split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);

    const enabledStrats = Array.from(document.querySelectorAll("[data-enabled-strat]"))
      .filter((cb) => cb.checked)
      .map((cb) => cb.dataset.enabledStrat);
    if (enabledStrats.length === 0) {
      showToast(tr("Select at least 1 active profile in the pool", "Выберите хотя бы 1 активный профиль в пуле"));
      return;
    }

    const patch = {
      strategy: $("cfg-strategy").value,
      enabled_strategies: enabledStrats,
      randomize: $("cfg-randomize").checked,
      sni_anchored_hole: $("cfg-sni-anchor").checked,
      two_stage_split: $("cfg-two-stage").checked,
      desync_server_hello: $("cfg-desync-sh").checked,
      subnet_bandit: $("cfg-bandit").checked,
      drop_spoofed_rst: $("cfg-drop-rst").checked,
      drop_spoofed_fin: $("cfg-drop-fin").checked,
      anti_prober_cloaking: $("cfg-anti-prober").checked,
      detect_replay_probes: $("cfg-replay-trap").checked,
      detect_os_mismatch: $("cfg-os-mismatch").checked,
      detect_stateless_syn_scanner: $("cfg-stateless-syn") ? $("cfg-stateless-syn").checked : true,
      smart_quic_circuit_breaker: $("cfg-quic-breaker").checked,
      ttl_paws_decoy: $("cfg-ttl-paws").checked,
      micro_pacing_enabled: $("cfg-micro-pace").checked,
      micro_pace_min_us: Number($("cfg-pace-min").value || 800),
      micro_pace_max_us: Number($("cfg-pace-max").value || 2200),
      rst_ttl_delta_threshold: Number($("cfg-rst-ttl").value),
      synack_window: Number($("cfg-synack-win").value),
      clamped_ack_window: Number($("cfg-ack-win").value),
      synack_window_min: Number($("cfg-synack-min").value),
      synack_window_max: Number($("cfg-synack-max").value),
      clamped_ack_window_min: Number($("cfg-ack-min").value),
      clamped_ack_window_max: Number($("cfg-ack-max").value),
      hole_start: Number($("cfg-hole-start").value),
      hole_end: Number($("cfg-hole-end").value),
      outbound_shaping_bytes: Number($("cfg-ws-bytes").value),
      outbound_shaping_packets: Number($("cfg-ws-pkts").value),
      long_session_drift_enabled: $("cfg-long-session-drift")
        ? $("cfg-long-session-drift").checked
        : true,
      sni_domains: parseLines("cfg-sni-domains"),
      bypass_sni_domains: parseLines("cfg-bypass-domains"),
      quic_mode: $("cfg-quic-mode").value,
      quic_decoy_enabled: $("cfg-quic-decoy").checked,
    };
    if (jwtRole === "admin") {
      patch.alerts_enabled = $("cfg-alerts-en").checked;
      patch.telegram_chat_id = $("cfg-tg-chat").value.trim();
      patch.webhook_url = $("cfg-webhook-url").value.trim();
      patch.alerts_cooldown_secs = Number($("cfg-alert-cd").value || 120);
      patch.alert_on_threat = $("cfg-al-threat").checked;
      patch.alert_on_rst_wave = $("cfg-al-rst").checked;
      patch.alert_on_autoban = $("cfg-al-ban").checked;
      const tokVal = $("cfg-tg-token").value.trim();
      if (tokVal !== "***") {
        patch.telegram_bot_token = tokVal;
      }
      if ($("cfg-forensics-enabled")) {
        patch.forensics_enabled = $("cfg-forensics-enabled").checked;
        patch.forensics_max_disk_mb = Number($("cfg-forensics-disk").value || 256);
      }
    }
    if ($("cfg-forensics-sample")) {
      patch.forensics_ok_sample_rate = Number($("cfg-forensics-sample").value || 1);
      if ($("cfg-forensics-rotate")) {
        patch.forensics_segment_rotate_secs = Number($("cfg-forensics-rotate").value || 300);
      }
      if ($("cfg-forensics-seg-mb")) {
        patch.forensics_segment_max_mb = Number($("cfg-forensics-seg-mb").value || 16);
      }
    }

    const resp = await apiFetch("/api/config", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    const out = await resp.json();
    if (!resp.ok) {
      showToast(tr("Validation error: ", "Ошибка валидации: ") + (out.error || resp.status));
      return;
    }
    populateConfigForm(out);
    setCfgDirty(false);
    showToast(tr("Calibration applied in RAM at runtime", "Калибровка применена в RAM на лету"));
    await refreshDashboard(true);
  });

  $("btn-reset-stats").addEventListener("click", async () => {
    if (
      !confirm(
        tr(
          "Reset packet counters, active flows, and heuristic stats? (Active ban sets are preserved)",
          "Сбросить счетчики пакетов, активные потоки и статистику эвристик? (Бан-лист сохранится)"
        )
      )
    ) {
      return;
    }
    const resp = await apiFetch("/api/reset", { method: "POST" });
    if (resp.ok) {
      showToast(tr("Telemetry counters reset", "Телеметрия сброшена"));
      await refreshDashboard();
    }
  });

  function renderShield(d) {
    const bn = d.bans || {};
    const activeBans = Array.isArray(bn.active_bans) ? bn.active_bans : [];
    const suspects = Array.isArray(bn.suspects) ? bn.suspects : [];

    $("bans-count-badge").textContent = String(bn.active_count ?? activeBans.length);
    $("sh-active-bans").textContent = fmtInt(bn.active_count ?? activeBans.length);
    $("sh-ban-status").textContent =
      bn.enabled === false
        ? tr("Shield disabled", "Щит отключен")
        : tr(
            `Shield active · Auto-ban: ${bn.auto_ban_enabled === false ? "off" : "on"}`,
            `Щит активен · Авто-бан: ${bn.auto_ban_enabled === false ? "выкл" : "вкл"}`
          );
    $("sh-auto-total").textContent = fmtInt(bn.auto_bans_total || 0);
    $("sh-kernel-drops").textContent = fmtInt(bn.ban_drops_kernel || 0);
    $("sh-engine-drops").textContent = fmtInt(bn.ban_drops_engine || 0);
    $("sh-cgnat-immune").textContent = fmtInt(bn.human_immune_count || 0);

    const suspTbody = $("suspects-tbody");
    if (suspects.length === 0) {
      suspTbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(
        tr("No suspicious scanner activity observed", "Подозрительных сканеров пока не зафиксировано")
      )}</td></tr>`;
    } else {
      suspTbody.innerHTML = suspects
        .slice(0, 80)
        .map((s) => {
          const kindLabel =
            s.kind === "non_tls_payload"
              ? tr("NON-TLS PAYLOAD", "NON-TLS ПЕЙЛОАД")
              : s.kind === "missing_or_ip_sni"
              ? tr("IP SCAN / NO SNI", "СКАН ПО IP / БЕЗ SNI")
              : s.kind === "foreign_sni"
              ? tr("FOREIGN SNI", "ЧУЖОЙ SNI")
              : s.kind === "stateless_syn_scanner"
              ? "RAW-SYN (MASSCAN)"
              : s.kind === "incomplete_tls_drip"
              ? tr("INCOMPLETE TLS DRIP", "КАПЕЛЬНЫЙ TLS (DRIP)")
              : tr("SYN FLOOD", "SYN-ФЛУД");
          const statusTag = s.is_banned
            ? `<span class="tag tag-ban">${esc(tr("BANNED", "ЗАБАНЕН"))}</span>`
            : s.is_immune
            ? `<span class="tag tag-immune">CGNAT IMMUNE</span>`
            : `<span class="tag tag-warn">${esc(tr("WATCHING", "НАБЛЮДЕНИЕ"))}</span>`;
          const actionBtn = s.is_banned
            ? `<button type="button" class="btn-mini unban" data-unban="${esc(s.ip)}">${esc(
                tr("Unban", "Разбанить")
              )}</button>`
            : `<button type="button" class="btn-mini ban" data-ban="${esc(s.ip)}" data-reason="Radar: ${esc(
                kindLabel
              )}">${esc(tr("Ban", "В бан"))}</button>`;
          return `<tr>
            <td>
              <code>${esc(s.ip)}</code>
              ${renderGeoSubline(d, s.ip, null)}
            </td>
            <td><span class="tag ${s.is_banned ? "tag-ban" : "tag-warn"}">${esc(kindLabel)}</span></td>
            <td><code>${esc(s.sample || "—")}</code></td>
            <td>${fmtInt(s.strikes)} / ${s.threshold > 0 ? fmtInt(s.threshold) : "∞"}</td>
            <td>${fmtTime(s.last_seen_unix_ms)}</td>
            <td>${statusTag}</td>
            <td>${actionBtn}</td>
          </tr>`;
        })
        .join("");
    }

    const filteredBans = activeBans.filter((b) => {
      if (!banSearch) return true;
      const geoTxt = fmtGeoText(lookupGeo(d, b.target, null));
      return `${b.target} ${b.source} ${b.reason} ${geoTxt}`.toLowerCase().includes(banSearch);
    });

    const bansTbody = $("bans-tbody");
    if (filteredBans.length === 0) {
      bansTbody.innerHTML = `<tr><td colspan="7" class="empty-cell">${esc(
        tr("No active bans", "Активных блокировок нет")
      )}</td></tr>`;
    } else {
      bansTbody.innerHTML = filteredBans
        .map((b) => {
          const ttlStr =
            b.remaining_secs == null
              ? tr("Permanent", "Навсегда")
              : fmtDuration(b.remaining_secs);
          const srcClass = b.is_auto ? "tag-warn" : b.source === "static_config" ? "tag-audit" : "tag-ban";
          const actionCell =
            b.source === "static_config"
              ? `<span class="muted">frontier.yaml</span>`
              : `<button type="button" class="btn-mini unban" data-unban="${esc(b.target)}">${esc(
                  tr("Unban", "Разбанить")
                )}</button>`;
          return `<tr>
            <td>
              <code>${esc(b.target)}</code>
              ${renderGeoSubline(d, b.target, null)}
            </td>
            <td><span class="tag ${srcClass}">${esc(b.source)}</span></td>
            <td>${esc(b.reason)}</td>
            <td>${esc(ttlStr)}</td>
            <td>${fmtInt(b.dropped_packets)}</td>
            <td>${fmtTime(b.created_unix_ms)}</td>
            <td>${actionCell}</td>
          </tr>`;
        })
        .join("");
    }
  }

  function renderSniMatrix(d) {
    const domains = (d.bans && Array.isArray(d.bans.sni_domains)) ? d.bans.sni_domains : [];
    const tbody = $("sni-domains-tbody");
    if (domains.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">${esc(
        tr("Waiting for TLS handshakes...", "Ожидание TLS-рукопожатий...")
      )}</td></tr>`;
      return;
    }
    const dCfg = (d.config && d.config.desync) || {};
    const stratMode = dCfg.strategy || "polymorphic";
    const enabledCnt = Array.isArray(dCfg.enabled_strategies) && dCfg.enabled_strategies.length > 0
      ? dCfg.enabled_strategies.length
      : 12;
    const desyncBadgeLbl =
      stratMode === "polymorphic"
        ? `PROTECTED · POLYMORPHIC (${enabledCnt}/12)`
        : `PROTECTED · ${String(stratMode).toUpperCase()}`;
    tbody.innerHTML = domains
      .slice(0, 30)
      .map((item) => {
        const modeTag =
          item.mode === "desync"
            ? `<span class="tag tag-desync">${esc(desyncBadgeLbl)}</span>`
            : item.mode === "fastpath"
            ? `<span class="tag tag-fastpath">FAST-PATH BYPASS</span>`
            : `<span class="tag tag-ban">FOREIGN / SCANNER</span>`;
        const h2Pct =
          item.handshakes > 0 ? Math.round((item.h2_count / item.handshakes) * 100) : 0;
        return `<tr>
          <td><code>${esc(item.domain)}</code></td>
          <td>${modeTag}</td>
          <td>${fmtInt(item.handshakes)}</td>
          <td>${fmtInt(item.h2_count)} <span class="muted">(${h2Pct}%)</span></td>
          <td>${fmtTime(item.last_seen_unix_ms)}</td>
        </tr>`;
      })
      .join("");
  }

  function buildUnifiedLogs(d) {
    const items = [];
    const bootNow = Date.now();
    const upMs = ((d.stats && d.stats.uptime_secs) || 0) * 1000;

    if (Array.isArray(d.upstream_logs)) {
      for (const l of d.upstream_logs) {
        items.push({
          key: `ul:${l.id || l.unix_ms}`,
          ts: l.unix_ms || bootNow,
          level: l.level || "INFO",
          cat:
            l.category === "CONFIG"
              ? "AUDIT"
              : ["COMPLETED", "SH_DESYNC", "WS_SHAPING", "QUIC_SHIELD", "QUIC"].includes(l.category)
              ? "DESYNC"
              : l.category === "CLOAKED" || l.category === "CLOAK"
              ? "FASTPATH"
              : l.category,
          src: l.subnet || "frontier",
          realIp: l.client_ip || null,
          msg: l.message || "",
        });
      }
    }

    if (d.heuristics && Array.isArray(d.heuristics.recent_events)) {
      for (const ev of d.heuristics.recent_events) {
        const approxUnix = bootNow - Math.max(0, upMs - (ev.timestamp_ms || 0));
        items.push({
          key: `ev:${ev.timestamp_ms}:${ev.subnet_v4}`,
          ts: approxUnix,
          level: "WARN",
          cat: "ANOMALY",
          src: ev.subnet_v4 || "—",
          realIp: ev.client_ip || null,
          msg: `[${ev.kind}] ${ev.detail}`,
        });
      }
    }

    if (Array.isArray(d.audit_logs)) {
      for (const a of d.audit_logs) {
        items.push({
          key: `au:${a.unix_ms}:${a.action}`,
          ts: a.unix_ms,
          level: a.level || "INFO",
          cat: a.action && a.action.startsWith("BAN_") ? "BAN" : "AUDIT",
          src: a.actor || "web",
          realIp: null,
          msg: `[${a.action}] ${a.detail}`,
        });
      }
    }

    items.sort((a, b) => b.ts - a.ts);
    return items;
  }

  function renderLogs(d) {
    const all = buildUnifiedLogs(d);
    $("logs-count-badge").textContent = String(all.length);

    const filtered = all.filter((it) => {
      if (logFilter !== "ALL" && it.cat !== logFilter) return false;
      if (logSearch) {
        const geoTxt = fmtGeoText(lookupGeo(d, it.realIp, it.src));
        const hay = `${it.cat} ${it.src} ${it.realIp || ""} ${geoTxt} ${it.msg}`.toLowerCase();
        if (!hay.includes(logSearch)) return false;
      }
      return true;
    });

    const tbody = $("logs-tbody");
    if (filtered.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">${esc(
        tr("No events matching filter", "Событий по выбранному фильтру нет")
      )}</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered
      .slice(0, 250)
      .map((it) => {
        const cls =
          it.cat === "DESYNC"
            ? "tag-desync"
            : it.cat === "FASTPATH"
            ? "tag-fastpath"
            : it.cat === "BAN"
            ? "tag-ban"
            : it.cat === "ANOMALY"
            ? "tag-warn"
            : "tag-audit";
        const hasDistinctReal = it.realIp && it.realIp !== it.src;
        const open = hasDistinctReal && isExpanded(it.key);
        const shownTarget = open ? it.realIp : it.src;
        const srcCellHtml = hasDistinctReal
          ? `<button type="button" class="ip-expand-chip" data-toggle-key="${esc(it.key)}" title="${esc(
              tr("Click to toggle client IP", "Нажмите, чтобы показать/скрыть реальный IP")
            )}">
               <span class="chev ${open ? "open" : ""}">▶</span>
               <code>${esc(shownTarget)}</code>
             </button>
             ${renderGeoSubline(d, it.realIp, it.src)}`
          : `<code>${esc(it.src)}</code>${renderGeoSubline(d, it.realIp || it.src, null)}`;

        const banTarget = open && it.realIp ? it.realIp : (it.realIp || it.src);
        const canBan = !isPrivateOrSystemTarget(banTarget) && (/^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(banTarget) || banTarget.includes(":"));
        const actionHtml = canBan
          ? `<button type="button" class="btn-mini ban" data-ban="${esc(banTarget)}" data-reason="Log event ban">${esc(
              tr("Ban IP", "Бан IP")
            )}</button>`
          : `<span class="muted">—</span>`;
        return `<tr>
          <td>${fmtTime(it.ts)}</td>
          <td>${esc(it.level)}</td>
          <td><span class="tag ${cls}">${esc(it.cat)}</span></td>
          <td>${srcCellHtml}</td>
          <td>${esc(it.msg)}</td>
          <td>${actionHtml}</td>
        </tr>`;
      })
      .join("");
  }

  function renderXRay(d) {
    const st = d.stats || {};
    const sni = st.sni_routing || {};
    const bn = d.bans || {};
    const qCfg = (d.config && d.config.quic) || {};
    const entries = Array.isArray(d.xray) ? d.xray : [];

    $("xray-count-badge").textContent = String(entries.length);
    $("xr-decoys").textContent = fmtInt(sni.decoys_injected || 0);
    $("xr-cloaked").textContent = fmtInt(sni.cloaked_probes || 0);
    $("xr-paced").textContent = fmtInt(sni.micro_paced_slices || 0);
    $("xr-quic").textContent = fmtInt(sni.quic_protected_flows || 0);
    $("xr-quic-mode").textContent = `${tr("Mode", "Режим")}: ${qCfg.mode || "protect"}`;
    $("xr-ech").textContent = fmtInt(sni.ech_handshakes || 0);
    $("xr-immune").textContent = fmtInt(bn.human_immune_count || 0);

    const listEl = $("xray-list");
    if (entries.length === 0) {
      listEl.innerHTML = `<div class="empty-cell">${esc(
        tr(
          "Waiting for TCP/TLS or UDP/QUIC handshake capture...",
          "Ожидание захвата рукопожатий TCP/TLS или UDP/QUIC..."
        )
      )}</div>`;
      return;
    }

    listEl.innerHTML = entries
      .slice(0, 32)
      .map((e) => {
        const isCloak = e.action === "cloaked_prober";
        const isQuic = e.proto === "udp_quic" || e.action === "quic_protected";
        const isFast = e.action === "fastpath";
        const hasRst = e.spoofed_rst_ttl != null && e.spoofed_rst_ttl > 0;

        const cloakLabel =
          e.strategy === "replay_cloak"
            ? "REPLAY TRAP CLOAK (H8)"
            : e.strategy === "os_mismatch_cloak"
            ? "OS≠JA4 STEALTH CLOAK (H9)"
            : e.strategy === "correlated_followup_cloak"
            ? "COORDINATED PROBE CLOAK (H17)"
            : "JA4 STEALTH CLOAK";
        const actionTag = isCloak
          ? `<span class="tag tag-cloak">${esc(cloakLabel)}</span>`
          : isQuic
          ? `<span class="tag tag-quic">QUIC / HTTP/3 SHIELD</span>`
          : isFast
          ? `<span class="tag tag-fastpath">KERNEL FAST-PATH</span>`
          : `<span class="tag tag-desync">SHAPED · ${esc(e.strategy)}</span>`;

        const osPill =
          e.client_os && e.client_os !== "—"
            ? `<span class="xray-pill${e.client_os.includes("Scanner") ? " crimson" : ""}">OS: ${esc(e.client_os)}</span>`
            : "";

        const rttPill =
          e.rtt_ms != null && e.rtt_ms > 0
            ? `<span class="xray-pill">RTT ${e.rtt_ms} ${tr("ms", "мс")}</span>`
            : "";

        const ttlBadge =
          e.decoy_ttl >= 32 && e.paws_shifted
            ? `<span class="xray-pill gold">TTL ${e.client_ttl} (${e.estimated_hops} hops) → Full-TTL PAWS Alert (TTL ${e.decoy_ttl})</span>`
            : e.decoy_ttl > 0
            ? `<span class="xray-pill gold">TTL ${e.client_ttl} (${e.estimated_hops} hops) → Decoy TTL ${e.decoy_ttl}${e.paws_shifted ? " + PAWS" : ""}</span>`
            : `<span class="xray-pill">TTL ${e.client_ttl} (${e.estimated_hops} hops)</span>`;

        const rstBadge = hasRst
          ? `<span class="xray-pill crimson">SPOOFED RST/FIN DROPPED (TTL ${e.spoofed_rst_ttl})</span>`
          : "";

        const sniRange =
          e.sni_start != null && e.sni_end != null
            ? `<span class="xray-pill">SNI [${e.sni_start}..${e.sni_end}) / ${e.total_wire_len} B</span>`
            : `<span class="xray-pill">${e.total_wire_len} B</span>`;

        const winBadge =
          !isQuic && e.synack_win > 0
            ? `<span class="xray-pill">SYN+ACK ${e.synack_win} B${e.stage2_split_byte > 0 ? ` · Cut @${e.stage2_split_byte} B` : ""}</span>`
            : "";

        const slices = Array.isArray(e.slices) ? e.slices : [];
        const inSlices = slices.filter((s) => s.direction === "in");
        const outSlices = slices.filter((s) => s.direction === "out");

        const renderBar = (arr, isOut) => {
          if (arr.length === 0) {
            return `<span class="muted" style="padding:3px 8px;font-size:11px">${
              isOut
                ? esc(tr("awaiting ServerHello / direct pass-through", "ожидание ServerHello / прямая передача"))
                : "UDP Initial Datagram"
            }</span>`;
          }
          const tot = Math.max(
            1,
            arr.reduce((acc, s) => acc + Math.max(24, Number(s.len || 0)), 0)
          );
          return arr
            .map((s) => {
              const flexPct = Math.max(14, Math.round((Math.max(24, s.len) / tot) * 100));
              if (s.is_decoy) {
                const decoyLbl =
                  e.decoy_ttl >= 32 && e.paws_shifted
                    ? `PAWS TLS-ALERT · ${s.len} B · FULL TTL=${e.decoy_ttl} · PAWS -2³⁰`
                    : `GHOST DECOY · ${s.len} B · TTL=${e.decoy_ttl}${e.paws_shifted ? " · PAWS -2³⁰" : " · AEAD"}`;
                return `<div class="xray-seg decoy" style="flex:${flexPct}">${decoyLbl}</div>`;
              }
              const paceLbl = s.delay_us > 0 ? ` · +${(s.delay_us / 1000).toFixed(2)} ms` : "";
              const cls = isCloak ? "xray-seg cloak-seg" : isOut ? "xray-seg out" : "xray-seg";
              return `<div class="${cls}" style="flex:${flexPct}">[${s.offset}..${s.offset + s.len}) · ${s.len} B${paceLbl}</div>`;
            })
            .join("");
        };

        const xrKey = `xr:${e.id}`;
        const xrOpen = e.client_ip && isExpanded(xrKey);
        const xrSrcLabel = xrOpen ? e.client_ip : e.client_subnet;
        const xrGeo = lookupGeo(d, e.client_ip, e.client_subnet);
        const xrGeoPill = xrGeo
          ? `<span class="xray-pill">${esc(countryFlag(xrGeo.country_code))}${esc(fmtGeoText(xrGeo))}</span>`
          : "";
        const xrSrcPill = e.client_ip
          ? `<span class="xray-pill clickable ${xrOpen ? "gold" : ""}" data-toggle-key="${esc(xrKey)}" title="${esc(
              tr("Click to reveal client IP", "Кликните, чтобы раскрыть реальный IP")
            )}">
               ${xrOpen ? "▾" : "▸"} ${esc(xrSrcLabel)}
             </span>`
          : `<span class="xray-pill">${esc(e.client_subnet)}</span>`;

        const cardCls = `xray-card${isCloak ? " cloak" : ""}${hasRst ? " rst-hit" : ""}`;
        return `<div class="${cardCls}">
          <div class="xray-head">
            <div class="xray-title-group">
              <span class="xray-sni">${esc(e.sni)}</span>
              ${actionTag}
              <span class="xray-pill gold">JA4: ${esc(e.ja4)}</span>
              ${osPill}
              ${rttPill}
              ${xrSrcPill}
              ${xrGeoPill}
            </div>
            <div class="xray-meta-pills">
              ${winBadge}
              ${sniRange}
              ${ttlBadge}
              ${rstBadge}
              <span class="muted">${fmtTime(e.unix_ms)}</span>
            </div>
          </div>
          <div class="xray-tracks">
            ${
              inSlices.length > 0
                ? `<div class="xray-track-row">
                    <span class="xray-track-lbl">Client → Edge</span>
                    <div class="xray-bar">${renderBar(inSlices, false)}</div>
                  </div>`
                : ""
            }
            <div class="xray-track-row">
              <span class="xray-track-lbl">Server → Edge</span>
              <div class="xray-bar">${renderBar(outSlices, true)}</div>
            </div>
          </div>
        </div>`;
      })
      .join("");
  }

  function renderDashboard(d, forceTables = false) {
    lastDashboard = d;
    const banner = $("upstream-banner");
    if (!d.reachable) {
      banner.textContent =
        tr("Connection to Frontier API lost: ", "Связь с Frontier API потеряна: ") +
        (d.last_error || tr("unreachable", "недоступен"));
      banner.classList.remove("hidden");
      $("hdr-conn-status").textContent = tr("Node unreachable", "Узел недоступен");
      return;
    }
    banner.classList.add("hidden");

    const st = d.stats || {};
    const hl = d.health || {};
    const hr = d.heuristics || {};
    const bn = d.bans || {};
    const ts = d.timeseries || [];
    const lastPt = ts[ts.length - 1] || {};
    const sni = st.sni_routing || {};
    const an = st.anomalies || {};
    const raw = st.raw_injections || {};

    $("hdr-version").textContent = "v" + (hl.version || "1.4.0");
    const ramPatched = Boolean(hl.ram_patched);
    const ramCnt = Number(hl.ram_patches_count || 0);
    const ramBadge = $("ram-patch-badge");
    if (ramBadge) {
      ramBadge.classList.toggle("hidden", !ramPatched);
      if (ramPatched) {
        ramBadge.textContent = tr(`⚡ RAM PATCH ACTIVE (${ramCnt})`, `⚡ RAM-ПАТЧ АКТИВЕН (${ramCnt})`);
      }
    }
    $("hdr-conn-status").textContent = `Signal Locked · NFQUEUE #${
      (d.config && d.config.nfqueue && d.config.nfqueue.queue_num) || 200
    } · Zero-Alloc Plane${ramPatched ? " · RAM Patched" : ""}`;

    // Signal-Path OLED Strip
    const totalRawDrops = Number(st.syn_drops_kernel || 0) + Number(st.ban_drops_kernel || 0);
    $("sig-st1").textContent = `${tr("bans", "банов")}: ${fmtInt(st.active_bans ?? bn.active_count ?? 0)} · ${fmtInt(totalRawDrops)} drops`;
    const dCfg = (d.config && d.config.desync) || {};
    $("sig-st2").textContent = `${dCfg.synack_window_min ?? 14}..${dCfg.synack_window_max ?? 42} B window`;
    $("sig-st3").textContent = `${fmtInt(sni.client_two_stage_splits || 0)} splits · ${fmtInt(sni.cloaked_probes || 0)} cloaked`;
    $("sig-st4").textContent = `${fmtInt(sni.server_hello_desync || 0)} SH · ${fmtInt(sni.decoys_injected || 0)} decoys`;
    const wsKib = Math.round(Number(sni.outbound_burst_shaped_bytes || 0) / 1024);
    $("sig-st5").textContent = `${fmtInt(wsKib)} KiB WS · ${fmtInt(sni.quic_protected_flows || 0)} QUIC`;
    $("sig-st6").textContent = `${fmtInt(st.rst_guards_active || 0)} guards · ${fmtInt((an.spoofed_rst_dropped || 0) + (an.spoofed_fin_dropped || 0))} RST/FIN`;

    // KPI Cards
    $("kpi-status").textContent = hl.status === "ok" ? "LOCKED · OK" : "DEGRADED";
    $("kpi-status").className = "kpi-value " + (hl.status === "ok" ? "accent-green" : "accent-red");
    $("kpi-uptime").textContent = `Uptime: ${fmtDuration(st.uptime_secs)} · nft: ${hl.nft_table_present ? "active" : "missing"}`;

    const tl = Number(st.threat_level || 0);
    const tlLabels =
      currentLang === "ru"
        ? ["0 — Штатно", "1 — Повышенный", "2 — Вмешательство"]
        : ["0 — Nominal", "1 — Elevated", "2 — Active Interference"];
    $("kpi-threat").textContent = tlLabels[tl] || String(tl);
    $("kpi-threat").className = "kpi-value " + (tl === 0 ? "" : tl === 1 ? "accent-amber" : "accent-red");
    $("kpi-subnets").textContent = tr(
      `Subnets /24 & /48: ${fmtInt(st.tracked_subnets)}`,
      `Подсетей /24 & /48: ${fmtInt(st.tracked_subnets)}`
    );

    const strats = st.strategies || [];
    const totSel = strats.reduce((a, s) => a + Number(s.selected || 0), 0);
    const totCmp = strats.reduce((a, s) => a + Number(s.completed || 0), 0);
    const ratePct = totSel > 0 ? Math.min(100, (totCmp / totSel) * 100).toFixed(1) : "100.0";
    $("kpi-success-rate").textContent = `${ratePct}%`;
    $("kpi-desync-totals").textContent = tr(
      `${fmtInt(totCmp)} / ${fmtInt(totSel)} handshakes`,
      `${fmtInt(totCmp)} / ${fmtInt(totSel)} рукопожатий`
    );

    $("kpi-fastpath").textContent = fmtInt(sni.fastpath_bypass);
    $("kpi-active-flows").textContent = tr(
      `In-flight: ${fmtInt(st.active_flows)} · H2 ALPN: ${fmtInt(sni.h2_alpn_seen || 0)}`,
      `В фазе: ${fmtInt(st.active_flows)} · H2 ALPN: ${fmtInt(sni.h2_alpn_seen || 0)}`
    );

    $("kpi-syn-drops").textContent = fmtInt(totalRawDrops);
    const combRate = ((lastPt.syn_drops_pps || 0) + (lastPt.ban_drops_pps || 0)).toFixed(1);
    $("kpi-syn-rate").textContent = tr(
      `Bans: ${fmtInt(st.active_bans ?? bn.active_count ?? 0)} · ${combRate} drops/s`,
      `Банов: ${fmtInt(st.active_bans ?? bn.active_count ?? 0)} · ${combRate} drops/s`
    );

    $("kpi-raw-ok").textContent = fmtInt(raw.ok);
    $("kpi-raw-err").textContent = tr(
      `SH: ${fmtInt(sni.server_hello_desync || 0)} · Errors: ${fmtInt(raw.err)}`,
      `SH: ${fmtInt(sni.server_hello_desync || 0)} · Ошибок: ${fmtInt(raw.err)}`
    );

    redrawOscillograms();

    if (d.config && d.config.desync) {
      const enCnt = Array.isArray(d.config.desync.enabled_strategies) && d.config.desync.enabled_strategies.length > 0
        ? d.config.desync.enabled_strategies.length
        : 12;
      $("lbl-active-mode").textContent =
        d.config.desync.strategy === "polymorphic"
          ? tr(
              `Mode: polymorphic · ${enCnt}/12 base + 4 anchors + 16 generative + PSD + Int8 ML`,
              `Режим: polymorphic · ${enCnt}/12 базовых + 4 якоря + 16 генеративных + PSD + Int8 ML`
            )
          : `${tr("Mode", "Режим")}: ${d.config.desync.strategy}`;
      if (!configLoadedOnce) {
        populateConfigForm(d.config);
        configLoadedOnce = true;
      }
    }

    const PHASE_STRAT_CODES = {
      sh: "S1: single_hole",
      dr: "S2: disorder_reverse",
      dh: "S3: dual_hole",
      ms: "S4: multi_slice",
      rg: "S5: guillotine",
      pc: "S6: checkerboard",
      pt: "S7: paws_teardown",
      wc: "S8: window_cascade",
      df: "S9: decoy_free_slice",
      dm: "S9: decoy_free_slice",
      cg: "S10: ccs_ack_gate",
      jm: "S11: jitter_morph",
      ir: "S12: inorder_step",
    };
    const PHASE_DECOY_CODES = {
      nd: "NoDecoy",
      bt: "Bounded-TTL",
      fp: "Full-TTL PAWS",
    };
    const PHASE_POST_CODES = {
      psd: "PSD Histogram Morph",
      ijm: "InorderJitterMorph",
      jm: "JitterMorph",
      pc: "Checkerboard",
      rg: "Guillotine",
      ir: "InorderStep",
    };
    const STATIC_HYBRID_SPECS = {
      hybrid_pep_morph: "S12: inorder_step → S12 · NoDecoy · InorderJitterMorph (H12 Anchor)",
      hybrid_ix_guillotine: "S8: window_cascade → S5: guillotine · NoDecoy · JitterMorph (H14 Anchor)",
      hybrid_bng_wide_psd: "S10: ccs_ack_gate → S5: guillotine · NoDecoy · PSD Histogram Morph (Wide-BNG Anchor)",
      hybrid_pep_psd: "S12: inorder_step → S12 · NoDecoy · PSD Histogram Morph (H12 PEP/PSD Anchor)",
      hybrid_cpe_shield: "S10: ccs_ack_gate → S5: guillotine · Full-TTL PAWS · PSD Histogram Morph",
      hybrid_stealth_h2: "S4: multi_slice → S5: guillotine · Bounded-TTL · PSD Histogram Morph",
      hybrid_cascade_paws: "S8: window_cascade → S10: ccs_ack_gate · Full-TTL PAWS · JitterMorph",
      hybrid_inorder_gate: "S8: window_cascade → S12: inorder_step · Full-TTL PAWS · InorderJitterMorph",
    };
    const isHybridName = (nm) => nm.startsWith("hybrid_") || nm.startsWith("gen_");
    const decodeHybridFormula = (nm) => {
      if (STATIC_HYBRID_SPECS[nm]) return STATIC_HYBRID_SPECS[nm];
      if (nm.startsWith("gen_")) {
        const parts = nm.slice(4).split("_");
        if (parts.length === 4) {
          const p1 = PHASE_STRAT_CODES[parts[0]] || parts[0];
          const p2 = PHASE_STRAT_CODES[parts[1]] || parts[1];
          const dec = PHASE_DECOY_CODES[parts[2]] || parts[2];
          const post = PHASE_POST_CODES[parts[3]] || PHASE_STRAT_CODES[parts[3]] || parts[3];
          return `${p1} → ${p2} · ${dec} · ${post}`;
        }
      }
      return "4-Phase Composable Hybrid";
    };

    const DEFAULT_HYBRID_SLOTS = [
      "hybrid_pep_morph",
      "hybrid_ix_guillotine",
      "hybrid_bng_wide_psd",
      "hybrid_pep_psd",
      "gen_cg_rg_fp_psd",
      "gen_pc_cg_fp_psd",
      "gen_ms_rg_bt_psd",
      "gen_pc_jm_bt_psd",
      "gen_cg_pc_nd_psd",
      "gen_wc_cg_fp_jm",
      "gen_jm_dr_fp_psd",
      "gen_wc_ir_fp_ijm",
    ];
    const baseStrats = strats.filter((s) => !isHybridName(String(s.strategy || "")));
    const rawHybrids = strats.filter((s) => isHybridName(String(s.strategy || "")));
    const hybridSource =
      rawHybrids.length > 0
        ? rawHybrids
        : DEFAULT_HYBRID_SLOTS.map((nm) => ({ strategy: nm, selected: 0, completed: 0 }));
    const hybridStrats = hybridSource.map((s) => {
      const nm = String(s.strategy || "");
      return {
        strategy: nm,
        selected: Number(s.selected || 0),
        completed: Number(s.completed || 0),
        phases: decodeHybridFormula(nm),
        isGenerative: nm.startsWith("gen_"),
      };
    });
    const renderStratRow = (s, isHybrid) => {
      const share = totSel > 0 ? (s.selected / totSel) * 100 : 0;
      const win = s.selected > 0 ? ((s.completed / s.selected) * 100).toFixed(1) : "100.0";
      const badge = isHybrid
        ? `<span class="strat-hybrid-badge">${esc(
            s.isGenerative ? tr("GEN 4-PHASE", "ГЕН 4-ФАЗЫ") : tr("ANCHOR", "ЯКОРЬ")
          )}</span>`
        : "";
      const subline = isHybrid && s.phases
        ? `<div class="strat-phase-sub">${esc(s.phases)}</div>`
        : "";
      return `<div class="strat-row${isHybrid ? " strat-row-hybrid" : ""}">
        <div class="strat-top">
          <span><b>${esc(s.strategy)}</b>${badge}</span>
          <span>${fmtInt(s.completed)} / ${fmtInt(s.selected)} (${win}% · ${share.toFixed(0)}%)</span>
        </div>
        ${subline}
        <div class="progress-track"><div class="progress-fill" style="width:${share.toFixed(1)}%"></div></div>
      </div>`;
    };
    const hybSel = hybridStrats.reduce((a, s) => a + s.selected, 0);
    const hybCmp = hybridStrats.reduce((a, s) => a + s.completed, 0);
    const hybridDivider = `<div class="strat-hybrid-divider">
      <span>⚡ ${esc(
        tr(
          "Generative & Anchor 4-Phase Hybrids (IN → SH → Decoy → Post-HS / PSD)",
          "Генеративные и якорные 4-фазные гибриды (IN → SH → Decoy → Post-HS / PSD)"
        )
      )}</span>
      <span>${fmtInt(hybCmp)} / ${fmtInt(hybSel)}</span>
    </div>`;

    $("strategies-bars").innerHTML =
      baseStrats.map((s) => renderStratRow(s, false)).join("") +
      hybridDivider +
      hybridStrats.map((s) => renderStratRow(s, true)).join("");

    const anomItems = [
      [tr("Forged TCP RST (H2)", "Поддельные TCP RST (H2)"), an.spoofed_rst_dropped || 0],
      [tr("Post-Handshake TCP RST", "Пост-хендшейк TCP RST"), an.post_handshake_rst_dropped || 0],
      [tr("Forged TCP FIN / TSopt (H6)", "Поддельные TCP FIN / TSopt (H6)"), an.spoofed_fin_dropped || 0],
      [tr("Non-TLS / Missing SNI Probes (H5)", "Сканеры не-TLS / без SNI (H5)"), an.active_probe || 0],
      [tr("Replay-Probe Trap (H8)", "Ловушка Replay-зондов (H8)"), an.censor_replay_detected || 0],
      [tr("OS/SYN ≠ JA4 Mismatch (H9)", "Кросс-сбой OS/SYN ≠ JA4 (H9)"), an.os_tls_mismatch || 0],
      [tr("16–24 KiB Freeze → 128K (H7)", "Заморозка 16–24 КиБ → 128K (H7)"), an.byte_budget_freeze || 0],
      [tr("Smart QUIC → TCP 0 ms (H11)", "Авто-откат QUIC → TCP 0мс (H11)"), an.quic_circuit_open || 0],
      [tr("Carrier Split-TCP / PEP (H12)", "Операторский Split-TCP / PEP (H12)"), an.pep_proxy_detected || 0],
      [tr("Stateless masscan / zmap ΔTTL (H13)", "Сканеры masscan / zmap ΔTTL (H13)"), an.stateless_syn_scanner || 0],
      [tr("Half-Open SYN Bursts (H1)", "Всплески SYN-флуда (H1)"), an.syn_burst_fanout || 0],
      [tr("SYN+ACK Blackhole (H3)", "Потеря SYN+ACK blackhole (H3)"), an.synack_blackhole || 0],
      [tr("SACK Hole Stalls (H4)", "Стагнация SACK-дыры (H4)"), an.hole_stall || 0],
      [tr("IX/ECMP Decoy Overreach (H14)", "Перелёт TTL-обманки IX/ECMP (H14)"), an.decoy_ttl_overreach || 0],
      [tr("Middlebox TCP rwnd Clamp (H15)", "Удушение TCP Window rwnd (H15)"), an.rwnd_zero_clamp || 0],
      [tr("Rogue Redirect ACK>SND.NXT (H16)", "Инъекция редиректа ACK>SND.NXT (H16)"), an.ack_ahead_of_snd_nxt || 0],
      [tr("Coordinated Follow-Up Probes (H17)", "Координированные зонды (H17)"), an.correlated_followup_probe || 0],
      [tr("Incomplete Drip TLS Scanners (H18)", "Капельные TLS-сканеры (H18)"), an.incomplete_ch_drip || 0],
      [tr("Synthetic SYN Options (H19)", "Синтетические опции SYN (H19)"), an.synthetic_syn_options || 0],
      [tr("SYN Window Anomaly (H20)", "Аномалия окна SYN (H20)"), an.syn_window_anomaly || 0],
      [tr("Fatal TLS Alert Tamper (H21)", "Транзитный Fatal TLS Alert (H21)"), an.transit_tls_alert_tamper || 0],
      [tr("Split-Scan & Metronome (H22)", "Split-Scan и метроном (H22)"), an.split_scan_and_metronome || 0],
      [tr("Impossible OS Stack (H23)", "Невозможный стек ОС (H23)"), an.impossible_os_stack || 0],
      [tr("Undersized QUIC Initial (H24)", "Укороченный QUIC Initial (H24)"), an.undersized_quic_initial || 0],
    ];
    $("anomalies-grid").innerHTML = anomItems
      .map(
        ([title, val]) => `<div class="anom-box">
          <span class="muted">${esc(title)}</span>
          <span class="anom-val ${val > 0 ? "accent-gold" : ""}">${fmtInt(val)}</span>
        </div>`
      )
      .join("");

    renderForensicsAnalytics(d);
    if (!forceTables && isUserInteractingWithTables()) {
      return;
    }

    const anConfigured = Boolean(d.analytics && d.analytics.configured);
    const subs = hr.top_subnets || [];
    $("subnets-tbody").innerHTML =
      subs.length === 0
        ? `<tr><td colspan="8" class="empty-cell">${esc(
            tr("No client subnets recorded yet", "Подсети пока не зафиксированы")
          )}</td></tr>`
        : subs
            .map((sub) => {
              const tot = (sub.successes || 0) + (sub.failures || 0);
              const wr = tot > 0 ? (((sub.successes || 0) / tot) * 100).toFixed(1) + "%" : "—";
              const rttCell =
                sub.avg_rtt_ms != null && sub.avg_rtt_ms > 0
                  ? `${sub.avg_rtt_ms} ${tr("ms", "мс")}`
                  : "—";
              const modeBadges = [
                sub.byte_freeze_boost ? `<span class="tag tag-warn">128K BOOST</span>` : "",
                sub.pep_mode ? `<span class="tag tag-warn">PEP MODE</span>` : "",
                sub.decoy_suppressed
                  ? `<span class="tag tag-audit" title="${esc(
                      tr(
                        "H14: decoys suppressed on short IX/ECMP path",
                        "H14: обманки отключены на коротком IX/ECMP маршруте"
                      )
                    )}">NO-DECOY</span>`
                  : "",
                sub.quic_circuit_open ? `<span class="tag tag-fastpath">QUIC→TCP</span>` : "",
                sub.warm_seeded ? `<span class="tag tag-fastpath" title="Cross-ASN / BGP Warm-Start">WARM</span>` : "",
              ]
                .filter(Boolean)
                .join(" ");
              const btn = anConfigured
                ? `<div class="action-pair">` +
                  `<button type="button" class="btn-mini" data-jump-an-sub="${esc(sub.subnet)}" title="${esc(
                    tr("Inspect subnet history in Analytics", "Открыть историю подсети в Аналитике")
                  )}">🔍 ${esc(tr("Analytics", "Аналитика"))}</button>` +
                  `<button type="button" class="btn-mini" data-jump-pin-sub="${esc(sub.subnet)}" data-jump-pin-strat="${esc(sub.preferred_strategy || "")}" title="${esc(
                    tr("Pin subnet profile in Playbook", "Закрепить профиль подсети в Playbook")
                  )}">📌 ${esc(tr("Pin", "Пин"))}</button>` +
                  `</div>`
                : `<span class="muted">UCB1 Auto</span>`;

              const members = Array.isArray(sub.client_ips) ? sub.client_ips : [];
              const subKey = `sub:${sub.subnet}`;
              const open = members.length > 0 && isExpanded(subKey);
              const firstIp = members.length > 0 ? members[0].ip : null;
              const subCell =
                members.length > 0
                  ? `<button type="button" class="subnet-toggle" data-toggle-key="${esc(subKey)}" title="${esc(
                      tr("Expand active client IPs in subnet", "Раскрыть реальные IP-адреса в подсети")
                    )}">
                       <span class="chev ${open ? "open" : ""}">▶</span>
                       <code>${esc(sub.subnet)}</code>
                       <span class="ip-count-pill">${members.length} IP</span>
                     </button>
                     ${renderGeoSubline(d, firstIp, sub.subnet)}`
                  : `<code>${esc(sub.subnet)}</code>${renderGeoSubline(d, null, sub.subnet)}`;

              let expandRow = "";
              if (open) {
                const memberItems = members
                  .map((m) => {
                    const mGeo = lookupGeo(d, m.ip, sub.subnet);
                    const mGeoHtml = mGeo
                      ? `<span class="muted">${esc(countryFlag(mGeo.country_code))}${esc(fmtGeoText(mGeo))}</span>`
                      : "";
                    const mRttHtml =
                      m.rtt_ms != null && m.rtt_ms > 0
                        ? `<span>RTT: <b>${m.rtt_ms} ${esc(tr("ms", "мс"))}</b></span>`
                        : "";
                    const canBanIp = !isPrivateOrSystemTarget(m.ip);
                    const ipBanBtn = canBanIp
                      ? `<button type="button" class="btn-mini ban" data-ban="${esc(m.ip)}" data-reason="Subnet drilldown IP ban">${esc(
                          tr("Ban IP", "Бан IP")
                        )}</button>`
                      : "";
                    return `<div class="subnet-member-item">
                      <div class="subnet-member-left">
                        <code>${esc(m.ip)}</code>
                        ${mGeoHtml}
                      </div>
                      <div class="subnet-member-right">
                        ${mRttHtml}
                        <span>OK: <b class="accent-green">${fmtInt(m.successes)}</b></span>
                        <span>${esc(tr("Fails", "Сбоев"))}: <b class="${m.failures > 0 ? "accent-red" : ""}">${fmtInt(m.failures)}</b></span>
                        <span>${esc(tr("Anomalies", "Аномалий"))}: <b class="${m.anomalies > 0 ? "accent-amber" : ""}">${fmtInt(m.anomalies)}</b></span>
                        ${ipBanBtn}
                      </div>
                    </div>`;
                  })
                  .join("");
                expandRow = `<tr class="subnet-expand-row"><td colspan="8"><div class="subnet-members-list">${memberItems}</div></td></tr>`;
              }

              const hybridBadge = sub.active_hybrid
                ? `<span class="tag tag-hybrid" title="${esc(
                    tr(
                      "Active 4-Phase Hybrid Profile in Ensemble / Pin",
                      "Активный 4-фазный гибрид в ансамбле / пине"
                    )
                  )}">⚡ ${esc(sub.active_hybrid)}</span> `
                : "";
              return `<tr>
                <td>${subCell}</td>
                <td><span class="tag tag-desync">${esc(sub.preferred_strategy)}</span> ${hybridBadge}${modeBadges}</td>
                <td>${esc(rttCell)}</td>
                <td>${fmtInt(sub.successes)}</td>
                <td class="${sub.failures > 0 ? "accent-red" : ""}">${fmtInt(sub.failures)}</td>
                <td>${wr}</td>
                <td class="${sub.anomaly_score > 0 ? "accent-amber" : ""}">${fmtInt(sub.anomaly_score)}</td>
                <td>${btn}</td>
              </tr>${expandRow}`;
            })
            .join("");

    renderSniMatrix(d);
    renderXRay(d);
    renderShield(d);
    renderLogs(d);
  }

  function fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (currentLang === "ru") {
      if (n < 1024) return `${n} Б`;
      if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} КиБ`;
      return `${(n / (1024 * 1024)).toFixed(2)} МиБ`;
    }
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  }

  let analyticsPeriodHours = 24;
  let analyticsFacetsLoaded = false;
  let lastPlaybookBundle = null;

  const STRATEGY_NAMES_12 = [
    "single_hole",
    "disorder_reverse",
    "dual_hole",
    "multi_slice",
    "record_guillotine",
    "paced_checkerboard",
    "paws_teardown",
    "window_cascade",
    "decoy_free_microslice",
    "ccs_ack_gate",
    "jitter_frame_morph",
    "inorder_record_step",
  ];

  function formatMaskShort(mask) {
    const m = Number(mask || 0) || 0x0fff;
    if ((m & 0x0fff) === 0x0fff) return tr("12/12 (all)", "12/12 (все)");
    const names = [];
    for (let i = 0; i < STRATEGY_NAMES_12.length; i++) {
      if ((m & (1 << i)) !== 0) names.push(STRATEGY_NAMES_12[i]);
    }
    return `${names.length}/12 (${names.join(", ")})`;
  }

  function localizeTtlClassification(delta, rawCls) {
    if (currentLang === "ru") return rawCls || "—";
    const d = Number(delta || 0);
    if (d >= 189 && d <= 193) return "Stateless Linux Raw-SYN (255 → 64, H13)";
    if (d >= 194 && d <= 201) return "Carrier Gi-LAN SYN-Proxy / LTE-PEP (255 → 64)";
    if (d >= 125 && d <= 129) return "Stateless Windows Raw-SYN (255 → 128, H13)";
    if (d >= 130 && d <= 137) return "Carrier Gi-LAN SYN-Proxy / PEP (255 → 128)";
    if (d < -3) return "Near-Path Transit RST/FIN Injector (TTL above client)";
    if (d > 3) return "Remote Spoofing / Route Shift (TTL below client)";
    return "Minor ECMP Path Jitter";
  }

  function localizeFreezeRange(lbl) {
    const s = String(lbl || "");
    return currentLang === "ru" ? s : s.replace(/КиБ/g, "KiB").replace(/КБ/g, "KiB");
  }

  function localizePatternCard(p, res) {
    if (currentLang === "ru") {
      return { title: p.title, evidence: p.evidence, recommendation: p.recommendation };
    }
    const cnt = fmtInt(p.events_count || 0);
    const tgts = fmtInt(p.affected_targets || 1);
    const code = String(p.code || "").endsWith("_H16") ? "SILENT_MITM_REDIRECT_H16" : p.code;
    switch (code) {
      case "DECOY_TTL_OVERREACH_H14":
        return {
          title: "Bounded-TTL Decoy Overreach on Short IX / ECMP Route (H14)",
          evidence: `Detected ${cnt} client socket self-reset events immediately following bounded-TTL control decoy emission.`,
          recommendation:
            "Causal DAG automatically suppresses decoys for the subnet (24h) and transitions to S9: decoy_free_microslice / S12: inorder_record_step.",
        };
      case "MIDDLEBOX_RWND_CLAMP_H15":
        return {
          title: "Silent Middlebox TCP Window Throttling (rwnd <= 256 B at wscale >= 6, H15)",
          evidence: `Observed ${cnt} sessions with artificial receive-window clamping without forged RST/FIN.`,
          recommendation:
            "Enable 128 KiB outbound shaping with S11: jitter_frame_morph (aperiodic prime frame lengths).",
        };
      case "SILENT_MITM_REDIRECT_H16":
        return {
          title: "Silent Rogue Redirect / MITM Payload Injection (Client ACK > SND.NXT, H16)",
          evidence: `In ${cnt} sessions the client acknowledged third-party injected bytes (HTTP 302 / TLS Alert) never transmitted by the origin.`,
          recommendation:
            "Causal escalator transitions affected subnets to S7: paws_teardown / S5: record_guillotine / S10: ccs_ack_gate.",
        };
      case "COORDINATED_DRIP_PROBES_H17_H18":
        return {
          title: "Coordinated Follow-Up Probing & Drip TLS Scanning (H17 + H18)",
          evidence: `Intercepted ${cnt} correlated cross-subnet follow-up probes and incomplete drip ClientHello scanners.`,
          recommendation:
            "H17 transparently isolates active probes to Stealth Cloak cover backend while H18 quarantines drip bots with CGNAT immunity.",
        };
      case "DPI_BYTE_THRESHOLD_FREEZE": {
        const fb = ((res && res.freeze_buckets) || [])
          .filter((b) => b.count > 0)
          .sort((a, b) => b.count - a.count)[0];
        const domLbl = fb ? localizeFreezeRange(fb.range_label) : "16–24 KiB";
        const minMax = fb && fb.min_bytes > 0 ? ` (${fmtInt(fb.min_bytes)}..${fmtInt(fb.max_bytes)} B)` : "";
        return {
          title: `Mid-Stream Byte-Budget Flow Freeze in ${domLbl}${minMax} Window (H7)`,
          evidence: `Observed ${cnt} mid-stream stalls across ${tgts} subnet(s) (dominant threshold: ${domLbl}).`,
          recommendation:
            "Apply StrategyPlaybook with force_128k_boost and S11: jitter_frame_morph / S6: paced_checkerboard / S7: paws_teardown.",
        };
      }
      case "TRANSIT_RST_FIN_INJECTOR": {
        const topTtl = ((res && res.ttl_clusters) || []).find((c) => c.delta < -3);
        const dStr = topTtl ? `ΔTTL = ${topTtl.delta}` : "TTL > client";
        const ipStr = topTtl && topTtl.sample_ip ? ` (sample IP: ${topTtl.sample_ip})` : "";
        return {
          title: `Near-Path Transit TCP RST/FIN Injection (${dStr})`,
          evidence: `Dropped ${cnt} forged teardown packets arriving with higher TTL than the authenticated client baseline${ipStr}.`,
          recommendation:
            "Keep drop_spoofed_rst (H2), drop_spoofed_fin (H6), and S7: paws_teardown active.",
        };
      }
      case "STATELESS_RAW_SYN_WAVE":
        return {
          title: "Stateless Raw-Socket Scanner Wave — masscan / zmap (ΔTTL = 191 / 127, H13)",
          evidence: `Detected ${cnt} probes matching userspace SYN TTL=255 paired with kernel OS RST signature.`,
          recommendation:
            "Heuristic H13 quarantines these source IPs in @ban_ips on the first packet prior to conntrack.",
        };
      case "STRATEGY_WINRATE_DIVERGENCE": {
        const active = ((res && res.strategy_matrix) || []).filter((s) => s.ok + s.fail >= 3);
        if (active.length >= 2) {
          const sorted = [...active].sort((a, b) => b.win_rate_pct - a.win_rate_pct);
          const best = sorted[0];
          const worst = sorted[sorted.length - 1];
          return {
            title: `Profile Win-Rate Divergence: ${best.strategy} (${best.win_rate_pct}%) vs ${worst.strategy} (${worst.win_rate_pct}%)`,
            evidence: `Within the selected slice, \`${best.strategy}\` completed ${fmtInt(best.ok)}/${fmtInt(best.ok + best.fail)} sessions while \`${worst.strategy}\` failed ${fmtInt(worst.fail)} sessions.`,
            recommendation: `Prune \`${worst.strategy}\` from Playbook allowed pool for this carrier slice and prioritize \`${best.strategy}\`.`,
          };
        }
        return { title: p.title, evidence: p.evidence, recommendation: p.recommendation };
      }
      case "CARRIER_DELIVERY_DEGRADATION": {
        const deg = ((res && res.grouped_rows) || []).filter((r) => r.fail >= 2 && r.win_rate_pct < 85);
        const worst = deg[0];
        if (worst) {
          return {
            title: `Delivery Degradation Across ${fmtInt(deg.length)} Segment(s) (min ${worst.win_rate_pct}% in ${worst.label})`,
            evidence: `Segment \`${worst.label}\`: ${fmtInt(worst.fail)} failures vs ${fmtInt(worst.ok)} completed handshakes (top profile: \`${worst.best_strategy}\`).`,
            recommendation:
              "Synthesize and apply a dedicated StrategyPlaybook LPM rule for this carrier ASN / subnet.",
          };
        }
        return { title: p.title, evidence: p.evidence, recommendation: p.recommendation };
      }
      default:
        return { title: p.title, evidence: p.evidence, recommendation: p.recommendation };
    }
  }

  let lastKnownPbDiffs = null;

  function updateAnalyticsNavBadge(chOk) {
    const badge = $("patterns-count-badge");
    if (!badge) return;
    if (chOk === false) {
      badge.textContent = "!";
      badge.className = "pill-count danger";
      badge.title = tr(
        "ClickHouse / frontier-analytics unreachable",
        "Нет связи с ClickHouse / frontier-analytics"
      );
    } else if (lastKnownPbDiffs != null && lastKnownPbDiffs > 0) {
      badge.textContent = `↻ ${lastKnownPbDiffs}`;
      badge.className = "pill-count warn";
      badge.title = tr(
        `${lastKnownPbDiffs} new/updated Playbook rules available in ClickHouse`,
        `В ClickHouse есть ${lastKnownPbDiffs} новых/обновлённых правил Playbook`
      );
    } else {
      badge.textContent = "OK";
      badge.className = "pill-count";
      badge.title = tr("ClickHouse synchronized", "ClickHouse синхронизирован");
    }
  }

  function renderForensicsAnalytics(d) {
    const an = d.analytics || {};
    const fr = d.forensics || {};
    const heur = d.heuristics || {};
    const navBtn = $("nav-tab-analytics");
    if (navBtn) {
      const showTab = Boolean(an.configured);
      navBtn.classList.toggle("hidden", !showTab);
      if (!showTab && navBtn.classList.contains("active")) {
        activateMainTab("overview");
      }
    }
    if (!an.configured || !$("ankpi-ch-state")) return;

    const h = an.health || {};
    const hwm = h.hwm || {};
    const chOk = Boolean(an.reachable && h.clickhouse_connected);
    updateAnalyticsNavBadge(chOk);

    $("ankpi-ch-state").textContent = !an.reachable
      ? "OFFLINE"
      : chOk
      ? "ONLINE · :9000"
      : "DEGRADED";
    $("ankpi-ch-state").className =
      "kpi-value " + (!an.reachable ? "accent-red" : chOk ? "accent-green" : "accent-amber");
    $("ankpi-ch-sub").textContent = an.last_error
      ? an.last_error
      : h.last_error
      ? h.last_error
      : hwm.forensics_segment
      ? `HWM: ${hwm.forensics_segment}`
      : tr("Awaiting first sealed segment", "Ожидание первого сегмента");

    $("ankpi-ingested").textContent = fmtInt(hwm.forensics_rows || 0);
    $("ankpi-dec-ingested").textContent = tr(
      `Reflex decisions (dec): ${fmtInt(hwm.decisions_rows || 0)}`,
      `Решений рефлекса (dec): ${fmtInt(hwm.decisions_rows || 0)}`
    );
    $("ankpi-lag").textContent = fmtBytes(h.lag_bytes || 0);
    $("ankpi-pending-segs").textContent = tr(
      `Pending seg: ${fmtInt(h.pending_forensic_segments || 0)} · dec: ${fmtInt(
        h.pending_decision_segments || 0
      )}`,
      `Ожидают seg: ${fmtInt(h.pending_forensic_segments || 0)} · dec: ${fmtInt(
        h.pending_decision_segments || 0
      )}`
    );

    const asnMmdb = Boolean(h.mmdb_asn_loaded);
    const ccMmdb = Boolean(h.mmdb_country_loaded);
    $("ankpi-mmdb").textContent =
      asnMmdb && ccMmdb ? "ASN + GEO" : asnMmdb || ccMmdb ? "PARTIAL" : "NO MMDB";
    $("ankpi-mmdb").className =
      "kpi-value " + (asnMmdb && ccMmdb ? "accent-green" : "accent-silver");
    $("ankpi-mmdb-sub").textContent = `ASN: ${
      asnMmdb ? tr("ready", "да") : tr("no", "нет")
    } · Country: ${ccMmdb ? tr("ready", "да") : tr("no", "нет")}`;

    $("ankpi-spool").textContent = fmtBytes(fr.archive_bytes || 0);
    $("ankpi-spool-sub").textContent = tr(
      `Sealed seg: ${fmtInt(fr.sealed_forensic_segments || 0)} · dec: ${fmtInt(
        fr.sealed_decision_segments || 0
      )}`,
      `Запечатано seg: ${fmtInt(fr.sealed_forensic_segments || 0)} · dec: ${fmtInt(
        fr.sealed_decision_segments || 0
      )}`
    );

    const autoSync = Boolean(h.auto_sync_enabled);
    $("ankpi-pb-mode").textContent = autoSync ? "AUTO-SYNC" : "ADVISORY";
    $("ankpi-pb-mode").className = "kpi-value " + (autoSync ? "accent-green" : "accent-gold");
    $("ankpi-pb-sub").textContent = tr(
      `Active rules: ${fmtInt(heur.playbook_rules || 0)} (v${fmtInt(heur.playbook_version || 0)})`,
      `Правил в ядре: ${fmtInt(heur.playbook_rules || 0)} (v${fmtInt(heur.playbook_version || 0)})`
    );
  }

  let anAutoSwitchedGroupBy = false;

  async function onOpenAnalyticsTab() {
    if (!lastAnalyticsRes && !anAutoSwitchedGroupBy && $("an-f-groupby")) {
      $("an-f-groupby").value = "asn";
    }
    if (!analyticsFacetsLoaded) {
      await Promise.all([loadAnalyticsFacets(false), loadPlaybookBundle(false)]);
      analyticsFacetsLoaded = true;
    }
  }

  function renderFacetsSelects(f) {
    if (!f) return;
    const asnSel = $("an-f-asn");
    if (asnSel) {
      const cur = asnSel.value;
      asnSel.innerHTML =
        `<option value="">${esc(tr("All carriers (any ASN)", "Все операторы (любой ASN)"))}</option>` +
        (f.asns || [])
          .map((a) => {
            const fl = countryFlag(a.country);
            return `<option value="${a.asn}">${esc(fl)}AS${a.asn} · ${esc(a.as_org || "—")} [${esc(
              a.country || "—"
            )}] (${fmtInt(a.events)})</option>`;
          })
          .join("");
      asnSel.value = cur;
    }
    const ccSel = $("an-f-country");
    if (ccSel) {
      const cur = ccSel.value;
      ccSel.innerHTML =
        `<option value="">${esc(tr("All countries", "Все страны"))}</option>` +
        (f.countries || [])
          .map((c) => `<option value="${esc(c)}">${esc(countryFlag(c))}${esc(c)}</option>`)
          .join("");
      ccSel.value = cur;
    }
    const osSel = $("an-f-os");
    if (osSel) {
      const cur = osSel.value;
      osSel.innerHTML =
        `<option value="">${esc(tr("All OS", "Все ОС"))}</option>` +
        (f.os_list || []).map((o) => `<option value="${esc(o)}">${esc(o)}</option>`).join("");
      osSel.value = cur;
    }
    const sniDl = $("an-sni-datalist");
    if (sniDl) {
      sniDl.innerHTML = (f.snis || [])
        .map((s) => `<option value="${esc(s)}"></option>`)
        .join("");
    }
  }

  async function loadAnalyticsFacets(notify) {
    try {
      const resp = await apiFetch("/api/analytics/facets");
      if (!resp.ok) {
        if (notify) showToast(tr("Failed to load ClickHouse facets", "Не удалось загрузить справочники ClickHouse"));
        return;
      }
      const f = await resp.json();
      lastFacetsPayload = f;
      renderFacetsSelects(f);
      if (notify) {
        showToast(
          tr(
            `Facets refreshed (CH events: ${fmtInt(f.total_events || 0)}, dec: ${fmtInt(
              f.total_decisions || 0
            )})`,
            `Справочники обновлены (событий в CH: ${fmtInt(f.total_events || 0)}, dec: ${fmtInt(
              f.total_decisions || 0
            )})`
          )
        );
      }
    } catch (_) {
      if (notify) showToast(tr("Error communicating with frontier-analytics", "Ошибка связи с frontier-analytics"));
    }
  }

  function buildAnalyticsQueryPayload(limitOverride) {
    const now = Date.now();
    const fromMs =
      analyticsPeriodHours > 0 ? now - analyticsPeriodHours * 3600 * 1000 : null;
    const asnRaw = ($("an-f-asn")?.value || "").trim();
    const ccRaw = ($("an-f-country")?.value || "").trim();
    const subRaw = ($("an-f-subnet")?.value || "").trim();
    const sniRaw = ($("an-f-sni")?.value || "").trim();
    const osRaw = ($("an-f-os")?.value || "").trim();
    const stratRaw = ($("an-f-strategy")?.value || "").trim();
    const scope = $("an-f-scope")?.value || "clients";
    if (anAutoSwitchedGroupBy && !subRaw && !asnRaw && $("an-f-groupby")) {
      $("an-f-groupby").value = "asn";
      anAutoSwitchedGroupBy = false;
    }
    const groupBy = $("an-f-groupby")?.value || "asn";
    const lim = limitOverride || Number($("an-f-limit")?.value || 100);

    const kinds = [];
    let anomaliesOnly = false;
    let excludeScanners = false;
    let scannersOnly = false;
    if (scope === "clients") {
      excludeScanners = true;
    } else if (scope === "anomalies") {
      anomaliesOnly = true;
      excludeScanners = true;
    } else if (scope === "scanners") {
      scannersOnly = true;
    } else if (scope.startsWith("kind:")) {
      kinds.push(scope.slice(5));
    }

    return {
      from_ms: fromMs,
      to_ms: now + 60000,
      strategies: stratRaw ? [stratRaw] : [],
      kinds,
      anomalies_only: anomaliesOnly,
      exclude_scanners: excludeScanners,
      scanners_only: scannersOnly,
      asn: asnRaw ? Number(asnRaw) : null,
      country: ccRaw || null,
      subnet_or_ip: subRaw || null,
      sni: sniRaw || null,
      os: osRaw || null,
      group_by: groupBy,
      limit: lim,
    };
  }

  async function executeAnalyticsQuery() {
    const btn = $("btn-an-run");
    if (btn) btn.disabled = true;
    try {
      const payload = buildAnalyticsQueryPayload();
      const resp = await apiFetch("/api/analytics/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await resp.json();
      if (!resp.ok) {
        showToast(body.error || tr("ClickHouse query error", "Ошибка запроса к ClickHouse"));
        return;
      }
      renderAnalyticsQueryResult(body);
    } catch (err) {
      showToast(err.message || tr("Analytics query execution failed", "Сбой выполнения аналитического запроса"));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function fmtShortTs(ms) {
    if (!ms) return "—";
    const d = new Date(ms);
    const dd = String(d.getDate()).padStart(2, "0");
    const mm = String(d.getMonth() + 1).padStart(2, "0");
    const hh = String(d.getHours()).padStart(2, "0");
    const mi = String(d.getMinutes()).padStart(2, "0");
    return currentLang === "ru" ? `${dd}.${mm} ${hh}:${mi}` : `${mm}-${dd} ${hh}:${mi}`;
  }

  function fmtFlagCountry(cc) {
    if (!cc) return "—";
    return `${countryFlag(cc)}${cc}`;
  }

  function drawAnalyticsTimelineChart() {
    const canvas = $("chart-an-timeline");
    if (!canvas || !lastAnalyticsRes) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const w = Math.max(260, rect.width - 12);
    const h = Math.max(165, rect.height - 12);
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, w, h);

    const padL = 48, padR = 14, padT = 12, padB = 24;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const points = Array.isArray(lastAnalyticsRes.timeline) ? lastAnalyticsRes.timeline : [];
    const seriesDefs = CHART_SERIES.an_timeline.filter((s) =>
      chartVisible.an_timeline.has(s.key)
    );

    if (points.length === 0) {
      ctx.fillStyle = "#7c7c86";
      ctx.font = "11.5px ui-monospace, monospace";
      ctx.fillText(
        tr("No data points in selected window", "Нет точек на выбранном интервале"),
        padL + 16,
        padT + plotH / 2
      );
      return;
    }

    let maxVal = 1;
    for (const pt of points) {
      for (const s of seriesDefs) {
        const v = Number(pt[s.key] || 0);
        if (v > maxVal) maxVal = v;
      }
    }
    maxVal = maxVal * 1.15;

    ctx.strokeStyle = "rgba(255, 255, 255, 0.06)";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#7c7c86";
    ctx.font = "10.5px ui-monospace, monospace";
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();
      const val = maxVal * (1 - i / 4);
      ctx.fillText(val >= 10 ? Math.round(val).toString() : val.toFixed(1), 4, y + 3);
    }

    const n = points.length;
    const xAtIdx = (i) =>
      n === 1 ? padL + plotW / 2 : padL + (i / (n - 1)) * plotW;
    const yAt = (val) => padT + plotH - (Math.min(val, maxVal) / maxVal) * plotH;

    const firstTs = points[0].ts_ms;
    const midTs = points[Math.floor((n - 1) / 2)].ts_ms;
    const lastTs = points[n - 1].ts_ms;
    ctx.fillStyle = "#7c7c86";
    ctx.fillText(fmtShortTs(firstTs), padL, h - 5);
    if (n > 2) {
      ctx.fillText(fmtShortTs(midTs), Math.max(padL, padL + plotW / 2 - 36), h - 5);
    }
    if (n > 1) {
      ctx.fillText(fmtShortTs(lastTs), Math.max(padL, w - padR - 72), h - 5);
    }

    if (n === 1) {
      const barW = Math.min(28, plotW / Math.max(1, seriesDefs.length * 2));
      seriesDefs.forEach((s, si) => {
        const v = Number(points[0][s.key] || 0);
        const bh = Math.max(2, padT + plotH - yAt(v));
        const bx = padL + plotW / 2 + (si - (seriesDefs.length - 1) / 2) * (barW + 6) - barW / 2;
        ctx.fillStyle = s.color;
        ctx.fillRect(bx, padT + plotH - bh, barW, bh);
      });
    } else {
      for (const s of seriesDefs) {
        ctx.beginPath();
        points.forEach((pt, idx) => {
          const x = xAtIdx(idx);
          const y = yAt(Number(pt[s.key] || 0));
          if (idx === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        });
        ctx.strokeStyle = s.color;
        ctx.lineWidth = 1.8;
        ctx.stroke();

        ctx.lineTo(xAtIdx(n - 1), padT + plotH);
        ctx.lineTo(xAtIdx(0), padT + plotH);
        ctx.closePath();
        ctx.fillStyle = s.fill;
        ctx.fill();

        if (n <= 64) {
          ctx.fillStyle = s.color;
          points.forEach((pt, idx) => {
            ctx.beginPath();
            ctx.arc(xAtIdx(idx), yAt(Number(pt[s.key] || 0)), 2.2, 0, Math.PI * 2);
            ctx.fill();
          });
        }
      }
    }

    canvas._anTimeline = { points, padL, plotW, n };
    if (!canvas._anHoverBound) {
      canvas._anHoverBound = true;
      const tip = $("tip-an-timeline");
      canvas.addEventListener("mousemove", (ev) => {
        const st = canvas._anTimeline;
        if (!st || !tip || st.points.length === 0) return;
        const r = canvas.getBoundingClientRect();
        const mx = ev.clientX - r.left;
        const ratio = Math.max(0, Math.min(1, (mx - st.padL) / Math.max(1, st.plotW)));
        const idx = Math.round(ratio * (st.n - 1));
        const pt = st.points[idx];
        if (!pt) return;
        tip.innerHTML =
          `<div><b>${esc(fmtShortTs(pt.ts_ms))}</b></div>` +
          `<div class="accent-green">OK: ${fmtInt(pt.ok)}</div>` +
          `<div class="accent-red">${esc(tr("Failures", "Сбои"))}: ${fmtInt(pt.fail)}</div>` +
          `<div class="accent-amber">${esc(tr("Scanners", "Сканеры"))}: ${fmtInt(pt.scanners)}</div>`;
        tip.style.left = `${Math.min(r.width - 150, Math.max(8, mx + 10))}px`;
        tip.style.top = `10px`;
        tip.classList.remove("hidden");
      });
      canvas.addEventListener("mouseleave", () => tip?.classList.add("hidden"));
    }
  }

  function redrawAnalyticsDashboard() {
    if (!lastAnalyticsRes) return;
    syncLegendButtons("an_timeline");
    drawAnalyticsTimelineChart();
  }

  function updateGroupedTableHeader(groupBy) {
    const th = $("anres-th-grp");
    const h2 = $("anres-group-title");
    const labels = {
      asn: tr("Carrier / ASN", "Оператор связи / ASN"),
      strategy: tr("Shaping Profile", "Профиль шейпинга"),
      subnet: tr("Client Subnet (/24 · /48)", "Подсеть клиента (/24 · /48)"),
      sni: tr("Target Domain (SNI)", "Целевой домен (SNI)"),
      os: tr("Client OS", "Клиентская ОС"),
      timeline: tr("Hourly Bucket", "Часовой интервал"),
      ttl_clusters: tr("ΔTTL Cluster", "Кластер ΔTTL"),
      scanner_sigs: tr("Scanner Signature", "Сигнатура сканера"),
    };
    const colLbl = labels[groupBy] || tr("Segment / Carrier ASN", "Срез / Оператор ASN");
    if (th) th.textContent = colLbl;
    if (h2) {
      h2.textContent = `${tr("Grouped Slice Breakdown", "Результаты группировки по выборке")} · ${colLbl}`;
    }
  }

  function renderGroupedTableRows(res) {
    updateGroupedTableHeader(res.group_by || "asn");
    const grouped = Array.isArray(res.grouped_rows) ? res.grouped_rows : [];
    const tbody = $("anres-grouped-tbody");
    if (!tbody) return;
    if (grouped.length === 0) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-cell">${esc(
        tr("No records match the selected filters", "По заданным фильтрам записей не найдено")
      )}</td></tr>`;
      return;
    }

    tbody.innerHTML = grouped
      .map((g) => {
        let rawLbl = g.label || g.key;
        if (currentLang !== "ru") {
          rawLbl = String(rawLbl)
            .replace("Без ASN / Неизвестная сеть", "Unassigned ASN / Unknown Network")
            .replace("<без SNI>", "<no SNI>");
        }
        const labelText =
          res.group_by === "timeline"
            ? fmtShortTs(Number(g.key || 0))
            : res.group_by === "ttl_clusters" && currentLang !== "ru"
            ? rawLbl.split(" · ")[0] + " · " + localizeTtlClassification(parseInt(g.key.replace(/[^\d+-]/g, ""), 10) || 0, rawLbl)
            : rawLbl;
        const gwr = Number(g.win_rate_pct ?? 100);
        const tlsWr = Number(g.tls_sni_win_rate_pct ?? gwr);
        const preSniFail = Number(g.pre_sni_fail || 0);
        const wrCls =
          g.ok + g.fail === 0
            ? "muted"
            : gwr < 85 && g.fail >= 2
            ? "accent-red"
            : "accent-green";
        const wrTitle =
          preSniFail > 0
            ? tr(
                `Target-SNI TLS Win-Rate: ${tlsWr.toFixed(1)}% · Pre-SNI Transport Loss: ${preSniFail}`,
                `Успешность TLS с SNI: ${tlsWr.toFixed(1)}% · Потери до SNI: ${preSniFail}`
              )
            : "";

        const subs = Array.isArray(g.subnets) ? g.subnets : [];
        const bgps = Array.isArray(g.bgp_prefixes) ? g.bgp_prefixes : [];
        const subCnt = Number(g.subnets_count || subs.length || 0);
        const grpKey = `ang:${g.key}`;
        const open = anRevealAllSubnets || anExpandedGroups.has(grpKey);

        const bgpHtml =
          bgps.length > 0
            ? `<div class="an-bgp-badges">${bgps
                .slice(0, 4)
                .map(
                  (b) =>
                    `<span class="an-bgp-pill" title="${esc(
                      tr("Parent BGP supernet from asn.mmdb", "Реальный BGP-префикс из asn.mmdb")
                    )}">BGP ${esc(b)}</span>`
                )
                .join("")}${bgps.length > 4 ? `<span class="muted">+${bgps.length - 4}</span>` : ""}</div>`
            : "";

        let subnetsHtml = "—";
        if (subs.length === 1 && subCnt <= 1) {
          const s = subs[0];
          subnetsHtml =
            `<div class="an-subnet-chips">` +
            `<span class="an-sub-chip"><code>${esc(s)}</code>` +
            `<button type="button" data-an-filter-sub="${esc(s)}" title="${esc(
              tr("Filter by subnet", "Отфильтровать по подсети")
            )}">🔍</button>` +
            `<button type="button" data-an-pin-sub="${esc(s)}" data-an-pin-strat="${esc(g.best_strategy || "")}" title="${esc(
              tr("Populate manual Playbook pin", "Подставить в ручной пин Playbook")
            )}">📌</button>` +
            `</span></div>${bgpHtml}`;
        } else if (subCnt > 0) {
          const word =
            currentLang === "ru"
              ? subCnt % 10 === 1 && subCnt % 100 !== 11
                ? "подсеть /24"
                : subCnt % 10 >= 2 && subCnt % 10 <= 4 && (subCnt % 100 < 10 || subCnt % 100 >= 20)
                ? "подсети /24"
                : "подсетей /24"
              : subCnt === 1
              ? "subnet /24"
              : "subnets /24";
          const chips = open
            ? `<div class="an-subnet-chips">${subs
                .map(
                  (s) =>
                    `<span class="an-sub-chip"><code>${esc(s)}</code>` +
                    `<button type="button" data-an-filter-sub="${esc(s)}" title="${esc(
                      tr("Filter by subnet", "Отфильтровать по подсети")
                    )}">🔍</button>` +
                    `<button type="button" data-an-pin-sub="${esc(s)}" data-an-pin-strat="${esc(g.best_strategy || "")}" title="${esc(
                      tr("Populate manual Playbook pin", "Подставить в ручной пин Playbook")
                    )}">📌</button>` +
                    `</span>`
                )
                .join("")}${
                subCnt > subs.length
                  ? `<span class="muted">${esc(
                      tr(`…+${fmtInt(subCnt - subs.length)} more`, `…ещё ${fmtInt(subCnt - subs.length)}`)
                    )}</span>`
                  : ""
              }</div>`
            : "";
          subnetsHtml =
            `<button type="button" class="subnet-toggle" data-an-toggle-grp="${esc(grpKey)}">` +
            `<span class="chev ${open ? "open" : ""}">▶</span>` +
            `<span class="ip-count-pill">${fmtInt(subCnt)} ${word}</span>` +
            `</button>${bgpHtml}${chips}`;
        } else if (bgpHtml) {
          subnetsHtml = bgpHtml;
        }

        const canDrillAsn = res.group_by === "asn" && g.asn > 0;
        const titleCell = canDrillAsn
          ? `<button type="button" class="subnet-toggle" data-an-filter-asn="${g.asn}" title="${esc(
              tr("Click to drill down into this ASN", "Клик — отфильтровать отчёт по этому ASN")
            )}"><b>${esc(labelText)}</b></button>`
          : `<b>${esc(labelText)}</b>`;
        const rttRetr = `${g.avg_rtt_ms > 0 ? g.avg_rtt_ms + " " + tr("ms", "мс") + " · " : ""}r=${Number(
          g.avg_retransmits || 0
        ).toFixed(2)}`;

        return `<tr>
          <td>${titleCell}</td>
          <td>${esc(fmtFlagCountry(g.country))}</td>
          <td>${subnetsHtml}</td>
          <td>${fmtInt(g.total)}</td>
          <td>${fmtInt(g.ok)}</td>
          <td class="${g.fail > 0 ? "accent-red" : ""}">${fmtInt(g.fail)}</td>
          <td class="${wrCls}" title="${esc(wrTitle)}"><b>${g.ok + g.fail > 0 ? gwr.toFixed(1) + "%" : "—"}</b>${
          preSniFail > 0 && tlsWr > gwr + 0.2
            ? `<div class="muted" style="font-size:10px">TLS: ${tlsWr.toFixed(1)}%</div>`
            : ""
        }</td>
          <td>${esc(rttRetr)}</td>
          <td><span class="tag tag-desync">${esc(g.best_strategy || "—")}</span></td>
        </tr>`;
      })
      .join("");
  }

  function renderAnalyticsQueryResult(res) {
    lastAnalyticsRes = res;
    $("an-empty-prompt")?.classList.add("hidden");
    $("an-results-wrap")?.classList.remove("hidden");

    const sum = res.summary || {};
    const patterns = Array.isArray(res.discovered_patterns) ? res.discovered_patterns : [];
    const grouped = Array.isArray(res.grouped_rows) ? res.grouped_rows : [];
    const stratMatrix = Array.isArray(res.strategy_matrix) ? res.strategy_matrix : [];
    const freezeBuckets = Array.isArray(res.freeze_buckets) ? res.freeze_buckets : [];
    const ttlClusters = Array.isArray(res.ttl_clusters) ? res.ttl_clusters : [];
    const decisions = Array.isArray(res.decisions) ? res.decisions : [];
    const events = Array.isArray(res.events) ? res.events : [];
    const kinds = Array.isArray(res.kind_breakdown) ? res.kind_breakdown : [];

    if ($("an-subtab-ev-badge")) {
      $("an-subtab-ev-badge").textContent = String(events.length + decisions.length);
    }

    const stepMin = Math.max(1, Math.round(Number(res.timeline_step_ms || 1800000) / 60000));
    if ($("anres-dash-step")) {
      $("anres-dash-step").textContent =
        stepMin >= 60
          ? tr(
              `Timeline bucket step: ${Math.round(stepMin / 60)} h`,
              `Шаг агрегации графика: ${Math.round(stepMin / 60)} ч`
            )
          : tr(
              `Timeline bucket step: ${stepMin} min`,
              `Шаг агрегации графика: ${stepMin} мин`
            );
    }

    $("anres-total").textContent = fmtInt(sum.total_events || 0);
    $("anres-elapsed").textContent = tr(
      `CH query time: ${fmtInt(sum.query_elapsed_ms || 0)} ms`,
      `Время запроса CH: ${fmtInt(sum.query_elapsed_ms || 0)} мс`
    );
    const wr = Number(sum.win_rate_pct ?? 100);
    const tlsWr = Number(sum.tls_sni_win_rate_pct ?? wr);
    const preSniFail = Number(sum.pre_sni_fail_events || 0);
    $("anres-winrate").textContent = `${wr.toFixed(1)}%`;
    $("anres-winrate").className =
      "kpi-value " + (wr < 85 && sum.fail_events > 0 ? "accent-red" : "accent-green");
    $("anres-okfail").textContent =
      preSniFail > 0
        ? tr(
            `TLS SNI: ${tlsWr.toFixed(1)}% · OK: ${fmtInt(sum.ok_events || 0)} · Pre-SNI: ${fmtInt(preSniFail)}`,
            `TLS SNI: ${tlsWr.toFixed(1)}% · OK: ${fmtInt(sum.ok_events || 0)} · До SNI: ${fmtInt(preSniFail)}`
          )
        : tr(
            `OK: ${fmtInt(sum.ok_events || 0)} · Fails: ${fmtInt(sum.fail_events || 0)}`,
            `OK: ${fmtInt(sum.ok_events || 0)} · Сбоев: ${fmtInt(sum.fail_events || 0)}`
          );
    $("anres-anoms").textContent = fmtInt(sum.anomaly_events || 0);
    $("anres-scanners").textContent = tr(
      `Scanners: ${fmtInt(sum.scanner_events || 0)}`,
      `Сканеров: ${fmtInt(sum.scanner_events || 0)}`
    );
    $("anres-asns").textContent = `${fmtInt(sum.unique_asns || 0)} ASN`;
    $("anres-ips").textContent = tr(
      `Subnets /24: ${fmtInt(sum.unique_subnets || 0)} · IPs: ${fmtInt(sum.unique_ips || 0)}`,
      `Подсетей /24: ${fmtInt(sum.unique_subnets || 0)} · IP: ${fmtInt(sum.unique_ips || 0)}`
    );

    const topMax = Math.max(1, ...grouped.slice(0, 6).map((g) => Number(g.total || 0)));
    if ($("an-dash-top-groups")) {
      $("an-dash-top-groups").innerHTML =
        grouped.length === 0
          ? `<div class="muted">${esc(tr("No data to visualize", "Нет данных для визуализации"))}</div>`
          : grouped
              .slice(0, 6)
              .map((g) => {
                const pct = ((Number(g.total || 0) / topMax) * 100).toFixed(1);
                const fl = g.country ? countryFlag(g.country) : "";
                const subNote =
                  g.subnets_count > 0
                    ? ` · ${fmtInt(g.subnets_count)} ${tr("sub.", "подс.")}`
                    : "";
                const gwr =
                  g.ok + g.fail > 0 ? `${Number(g.win_rate_pct ?? 100).toFixed(1)}%` : "—";
                const drillAttr =
                  res.group_by === "asn" && g.asn > 0
                    ? `data-an-filter-asn="${g.asn}"`
                    : res.group_by === "subnet"
                    ? `data-an-filter-sub="${esc(g.key)}"`
                    : "";
                const dashLbl =
                  currentLang !== "ru"
                    ? String(g.label || g.key)
                        .replace("Без ASN / Неизвестная сеть", "Unassigned ASN / Unknown Network")
                        .replace("<без SNI>", "<no SNI>")
                    : g.label || g.key;
                return `<div class="strat-row an-dash-row" ${drillAttr}>
                  <div class="strat-top">
                    <span><b>${esc(fl)}${esc(dashLbl)}</b><span class="muted">${esc(
                  subNote
                )}</span></span>
                    <span>${fmtInt(g.total)} (${esc(gwr)} · ${esc(g.best_strategy || "—")})</span>
                  </div>
                  <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
                </div>`;
              })
              .join("");
    }
    if ($("an-dash-kinds")) {
      $("an-dash-kinds").innerHTML = kinds
        .map(
          (k) =>
            `<button type="button" class="an-kind-pill" data-an-filter-kind="${esc(
              k.kind
            )}" title="${esc(
              tr(`Filter slice by event kind ${k.kind}`, `Отфильтровать срез по типу события ${k.kind}`)
            )}">` +
            `<span>${esc(k.kind)}</span><b>${fmtInt(k.count)}</b></button>`
        )
        .join("");
    }
    requestAnimationFrame(() => redrawAnalyticsDashboard());

    renderGroupedTableRows(res);

    const viterbiRegimes = Array.isArray(res.viterbi_regimes) ? res.viterbi_regimes : [];
    const localizeRegime = (code) => {
      switch (code) {
        case "post_hs_etc_shaper":
          return tr("Post-HS Statistical Shaper (ETC)", "Post-HS пороговый шейпер (ETC)");
        case "active_injector":
          return tr("Active Teardown / Redirect Injector", "Активный инжектор RST/FIN/Redirect");
        case "split_tcp_pep":
          return tr("Carrier Gi-LAN Split-TCP PEP", "Операторский Gi-LAN Split-TCP PEP");
        case "short_ix_no_decoy":
          return tr("Short IX / ECMP (Decoy-Free)", "Короткий IX / ECMP (без TTL-обманок)");
        case "tls_record_parser":
          return tr("Stateful TLS Record Parser", "Инспектор границ TLS Record");
        default:
          return tr("Transparent / Nominal Transit", "Прозрачный тракт (номинальный)");
      }
    };
    if ($("viterbi-regimes-grid")) {
      $("viterbi-regimes-grid").innerHTML =
        viterbiRegimes.length === 0
          ? `<div class="panel-card"><span class="muted">${esc(
              tr(
                "No carrier transit regimes decoded on this slice yet.",
                "На выбранном срезе пока недостаточно данных для декодера Витерби."
              )
            )}</span></div>`
          : viterbiRegimes
              .slice(0, 12)
              .map((vr) => {
                const isClean = vr.current_regime === "transparent";
                const sevCls = isClean ? "sev-info" : "sev-high";
                const tagCls = isClean ? "tag-fastpath" : "tag-warn";
                const fl = vr.country ? countryFlag(vr.country) : "";
                const bgpSuffix = vr.bgp_prefix ? ` · BGP ${vr.bgp_prefix}` : "";
                const carrierLbl =
                  vr.asn > 0
                    ? `${fl}${vr.country ? vr.country + " · " : ""}AS${vr.asn} · ${vr.as_org || "—"}${bgpSuffix}`
                    : `${fl}${vr.carrier_key}`;
                const cpTxt =
                  vr.last_change_point_ms > 0
                    ? tr(
                        `Change-point: ${fmtTime(vr.last_change_point_ms)} (${vr.transitions_count} shifts)`,
                        `Смена режима: ${fmtTime(vr.last_change_point_ms)} (переходов: ${vr.transitions_count})`
                      )
                    : tr("Stable regime (0 shifts)", "Стабильный режим (0 переходов)");
                const ensTxt = (Array.isArray(vr.recommended_ensemble) ? vr.recommended_ensemble : [])
                  .map((s) => `${s.profile} (${s.weight_pct}%)`)
                  .join(" + ");
                return `<div class="pattern-card ${sevCls}">
                  <div class="pattern-head">
                    <span class="tag ${tagCls}">VITERBI · ${esc(vr.current_regime)} · ${
                  vr.confidence_pct || 0
                }%</span>
                    <span class="muted">${fmtInt(vr.sample_count)} ${esc(
                  tr("obs", "набл.")
                )}</span>
                  </div>
                  <div class="pattern-title">${esc(carrierLbl)} — ${esc(
                  localizeRegime(vr.current_regime)
                )}</div>
                  <div class="pattern-evidence">${esc(cpTxt)}</div>
                  <div class="pattern-rec">${esc(
                    tr("Recommended Ensemble: ", "Рекомендуемый ансамбль: ") + (ensTxt || "—")
                  )}</div>
                </div>`;
              })
              .join("");
    }

    const corrWaves = Array.isArray(res.cross_asn_correlations) ? res.cross_asn_correlations : [];
    const corrCardsHtml = corrWaves
      .slice(0, 6)
      .map((w) => {
        const sevClass = w.severity === "high" ? "sev-high" : "sev-medium";
        const tagClass = w.severity === "high" ? "tag-ban" : "tag-warn";
        const scopeCnt = Math.max(
          Array.isArray(w.affected_asns) ? w.affected_asns.length : 0,
          Array.isArray(w.affected_bgp_prefixes) ? w.affected_bgp_prefixes.length : 0
        );
        const carriersTxt = Array.isArray(w.affected_carriers) && w.affected_carriers.length > 0
          ? w.affected_carriers.join(", ")
          : "";
        const bgpsTxt = Array.isArray(w.affected_bgp_prefixes) && w.affected_bgp_prefixes.length > 0
          ? `BGP: ${w.affected_bgp_prefixes.join(", ")}`
          : "";
        const evTxt = [carriersTxt, bgpsTxt].filter(Boolean).join(" · ") || w.evidence || "";
        const winHint = w.min_synack_win ? ` · min SYN+ACK >= ${w.min_synack_win} B` : "";
        const boostHint = w.force_128k_boost ? " · 128K Boost" : "";
        return `<div class="pattern-card ${sevClass}">
          <div class="pattern-head">
            <span class="tag ${tagClass}">CROSS-ASN WAVE · ${esc(w.signature_kind || "WAVE")}</span>
            <span class="muted">${esc(
              tr(
                `${fmtInt(w.total_events || 0)} events · scopes: ${fmtInt(scopeCnt)}`,
                `${fmtInt(w.total_events || 0)} событий · сегментов: ${fmtInt(scopeCnt)}`
              )
            )}</span>
          </div>
          <div class="pattern-title">${esc(w.summary || w.title || w.signature_key || "—")}</div>
          <div class="pattern-evidence">${esc(evTxt)}</div>
          <div class="pattern-rec">${esc(
            tr("Immunization Profile: ", "Профиль иммунизации: ") +
              (w.recommended_profile || "—") +
              winHint +
              boostHint
          )}</div>
        </div>`;
      })
      .join("");

    $("patterns-grid").innerHTML =
      patterns.length === 0 && corrWaves.length === 0
        ? `<div class="panel-card"><span class="muted">${esc(
            tr(
              "No anomalous transport patterns or degradation detected on the selected slice.",
              "На выбранном срезе аномальных паттернов или деградации не выявлено."
            )
          )}</span></div>`
        : corrCardsHtml +
          patterns
            .map((p) => {
              const loc = localizePatternCard(p, res);
              const sevClass =
                p.severity === "high"
                  ? "sev-high"
                  : p.severity === "medium"
                  ? "sev-medium"
                  : "sev-info";
              const tagClass =
                p.severity === "high"
                  ? "tag-ban"
                  : p.severity === "medium"
                  ? "tag-warn"
                  : "tag-fastpath";
              return `<div class="pattern-card ${sevClass}">
                <div class="pattern-head">
                  <span class="tag ${tagClass}">${esc((p.severity || "info").toUpperCase())} · ${esc(
                p.code
              )}</span>
                  <span class="muted">${esc(
                    tr(
                      `${fmtInt(p.events_count)} events · targets: ${fmtInt(p.affected_targets)}`,
                      `${fmtInt(p.events_count)} событий · целей: ${fmtInt(p.affected_targets)}`
                    )
                  )}</span>
                </div>
                <div class="pattern-title">${esc(loc.title)}</div>
                <div class="pattern-evidence">${esc(loc.evidence)}</div>
                <div class="pattern-rec">${esc(loc.recommendation)}</div>
              </div>`;
            })
            .join("");

    $("forensic-strategies-tbody").innerHTML = stratMatrix
      .map((st) => {
        const tot = Number(st.ok || 0) + Number(st.fail || 0);
        const swr = tot > 0 ? `${Number(st.win_rate_pct ?? 100).toFixed(1)}%` : "—";
        const cls =
          tot === 0
            ? "muted"
            : st.win_rate_pct < 85 && st.fail >= 2
            ? "accent-amber"
            : "accent-green";
        const rttTxt = st.avg_rtt_ms > 0 ? `${st.avg_rtt_ms}${tr("ms", "мс")} · ` : "";
        return `<tr>
          <td><span class="tag tag-desync">${esc(st.strategy)}</span></td>
          <td>${fmtInt(st.ok)}</td>
          <td class="${st.fail > 0 ? "accent-red" : ""}">${fmtInt(st.fail)}</td>
          <td class="${cls}"><b>${esc(swr)}</b></td>
          <td>${tot > 0 ? `${esc(rttTxt)}r=${Number(st.avg_retransmits || 0).toFixed(2)}` : "—"}</td>
        </tr>`;
      })
      .join("");

    const totFreeze = freezeBuckets.reduce((a, b) => a + Number(b.count || 0), 0);
    $("freeze-buckets-bars").innerHTML = freezeBuckets
      .map((b) => {
        const cnt = Number(b.count || 0);
        const pct = totFreeze > 0 ? (cnt / totFreeze) * 100 : 0;
        const rangeHint =
          cnt > 0 && b.min_bytes > 0
            ? ` (${fmtInt(b.min_bytes)}..${fmtInt(b.max_bytes)} ${tr("B", "Б")})`
            : "";
        return `<div class="strat-row">
          <div class="strat-top">
            <span><b>${esc(localizeFreezeRange(b.range_label))}</b><span class="muted">${esc(
          rangeHint
        )}</span></span>
            <span>${fmtInt(cnt)} (${pct.toFixed(0)}%)</span>
          </div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%"></div></div>
        </div>`;
      })
      .join("");

    $("ttl-clusters-tbody").innerHTML =
      ttlClusters.length === 0
        ? `<tr><td colspan="4" class="empty-cell">${esc(
            tr("No anomalous ΔTTL clusters in slice", "Аномальных ΔTTL в срезе нет")
          )}</td></tr>`
        : ttlClusters
            .map((c) => {
              const sign = c.delta > 0 ? `+${c.delta}` : String(c.delta);
              return `<tr>
                <td><span class="tag ${c.delta < -3 ? "tag-ban" : "tag-warn"}">${esc(sign)}</span></td>
                <td>${esc(localizeTtlClassification(c.delta, c.classification))}</td>
                <td>${fmtInt(c.count)}</td>
                <td><code>${esc(c.sample_ip)}</code></td>
              </tr>`;
            })
            .join("");

    $("anres-decisions-tbody").innerHTML =
      decisions.length === 0
        ? `<tr><td colspan="5" class="empty-cell">${esc(
            tr(
              "No reflex profile escalations recorded in selected window",
              "Переключений профилей на выбранном интервале не зафиксировано"
            )
          )}</td></tr>`
        : decisions
            .map((dec) => {
              const fl = dec.country ? countryFlag(dec.country) : "";
              const asnLabel =
                dec.asn > 0
                  ? ` · ${fl}${dec.country || "—"} · AS${dec.asn} ${dec.as_org || ""}`
                  : "";
              const modes = [
                dec.local_veto_mask ? `veto=0x${Number(dec.local_veto_mask).toString(16)}` : "",
                dec.boost_128k ? "128K-BOOST" : "",
                dec.pep_mode ? "PEP" : "",
                dec.quic_breaker ? "QUIC-BRK" : "",
              ]
                .filter(Boolean)
                .join(" · ") || "—";
              return `<tr>
                <td><b>#${fmtInt(dec.dec_seq)}</b> · ${fmtTime(dec.ts_ms)}</td>
                <td><code>${esc(dec.subnet)}</code><div class="geo-subline">${esc(
                dec.client_ip + asnLabel
              )}</div></td>
                <td><span class="tag tag-warn">${esc(dec.trigger)}</span></td>
                <td><code>${esc(dec.old_strategy)} → ${esc(dec.new_strategy)}</code></td>
                <td><code>${esc(modes)}</code></td>
              </tr>`;
            })
            .join("");

    $("forensic-anoms-tbody").innerHTML =
      events.length === 0
        ? `<tr><td colspan="7" class="empty-cell">${esc(
            tr("No session passports in slice", "Паспортов в выборке нет")
          )}</td></tr>`
        : events
            .map((a) => {
              const dTtl =
                a.anomaly_ttl > 0
                  ? ` → ${a.anomaly_ttl} (Δ${a.delta_ttl > 0 ? "+" + a.delta_ttl : a.delta_ttl})`
                  : "";
              const rtt = a.syn_rtt_ms > 0 ? ` · ${a.syn_rtt_ms}${tr("ms", "мс")}` : "";
              const fl = a.country ? countryFlag(a.country) : "";
              const asnSub =
                a.asn > 0
                  ? `${fl}${a.country ? a.country + " · " : ""}AS${a.asn} ${a.as_org || ""}`
                  : `${fl}${a.country ? a.country + " · " : ""}${a.subnet || ""}`;
              const sniStrat = [a.os || "—", a.sni || "—", a.strategy ? `[${a.strategy}]` : ""]
                .filter(Boolean)
                .join(" · ");
              const flagsSample =
                [
                  Array.isArray(a.flags) && a.flags.length ? a.flags.join(",") : "",
                  a.proto_sig ? `[${a.proto_sig}]` : "",
                  a.sample || "",
                ]
                  .filter(Boolean)
                  .join(" ") || "—";
              const tagCls = a.is_anomaly ? "tag-warn" : "tag-fastpath";
              return `<tr>
                <td>${fmtTime(a.ts_ms)}</td>
                <td><span class="tag ${tagCls}">${esc(a.kind)}</span></td>
                <td>
                  <code>${esc(a.client_ip)}</code>
                  <div class="geo-subline">${esc(asnSub)}</div>
                </td>
                <td><code>${esc(sniStrat)}</code></td>
                <td>${a.syn_ttl || 0}${esc(dTtl)}${esc(rtt)}</td>
                <td>${fmtBytes(a.shaped_bytes || 0)} · r=${a.retransmits || 0}</td>
                <td><code>${esc(flagsSample)}</code></td>
              </tr>`;
            })
            .join("");
  }

  async function exportAnalyticsSlice(format) {
    try {
      const payload = Object.assign(buildAnalyticsQueryPayload(10000), { format });
      const resp = await apiFetch(`/api/analytics/export?format=${encodeURIComponent(format)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!resp.ok) {
        showToast(tr("Slice export error: HTTP ", "Ошибка экспорта выборки: HTTP ") + resp.status);
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
      a.href = url;
      a.download = `frontier-analytics-${stamp}.${format === "csv" ? "csv" : "jsonl"}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(tr(`Slice exported (${format.toUpperCase()})`, `Выборка выгружена (${format.toUpperCase()})`));
    } catch (_) {
      showToast(tr("Failed to export slice", "Не удалось экспортировать выборку"));
    }
  }

  async function loadPlaybookBundle(notify) {
    try {
      const minSamples = Number($("pb-min-samples")?.value || 10);
      const resp = await apiFetch(`/api/analytics/playbook?min_samples=${minSamples}`);
      if (!resp.ok) {
        if (notify) showToast(tr("Failed to fetch Playbook data", "Не удалось получить данные Playbook"));
        return;
      }
      const bundle = await resp.json();
      lastPlaybookBundle = bundle;
      renderPlaybookBundle(bundle);
      if (notify) {
        showToast(
          tr("Playbook recommendations recalculated from ClickHouse", "Рекомендации Playbook пересчитаны из ClickHouse")
        );
      }
    } catch (_) {
      if (notify) showToast(tr("Playbook synthesis error", "Ошибка расчёта Playbook"));
    }
  }

  function formatRuleEnsembleHtml(r) {
    const ens = Array.isArray(r.ensemble) ? r.ensemble : [];
    const regBadge = r.viterbi_regime
      ? `<span class="an-bgp-pill" title="HMM + Viterbi">V:${esc(r.viterbi_regime)}</span>`
      : "";
    const quicBadge = r.quic_profile
      ? `<span class="an-bgp-pill" title="QUIC Stratification">Q:${esc(r.quic_profile)}</span>`
      : "";
    const kh = r.knobs_hint;
    const knobsBadge = kh
      ? `<span class="an-bgp-pill" title="MicroKnobs">win=${kh.synack_win_min}..${kh.synack_win_max} · ${kh.shaping_budget_kib}K</span>`
      : "";
    if (ens.length === 0) {
      return `<span class="tag tag-desync">${esc(r.preferred_strategy || "mask-only")}</span>${
        regBadge || quicBadge || knobsBadge
          ? `<div class="an-bgp-badges">${regBadge}${quicBadge}${knobsBadge}</div>`
          : ""
      }`;
    }
    const pills = ens
      .map(
        (s) =>
          `<span class="tag tag-desync">${esc(s.profile)} <b>${Number(s.weight_pct || 0)}%</b></span>`
      )
      .join(" ");
    const canary = r.canary_pct ? ` <span class="an-bgp-pill">+${r.canary_pct}% canary</span>` : "";
    return `<div>${pills}</div><div class="an-bgp-badges">${regBadge}${quicBadge}${knobsBadge}${canary}</div>`;
  }

  function renderPlaybookBundle(bundle) {
    const active = bundle?.active || {};
    const rec = bundle?.recommendations || {};
    const cfg = bundle?.config || {};
    const ml = bundle?.ml || {};
    const adv = bundle?.adversarial || {};
    const corr = bundle?.correlations || {};
    const liveNeural = lastDashboard?.heuristics?.neural || {};

    const genHybrids = Array.isArray(ml.generative_hybrids)
      ? ml.generative_hybrids
      : Array.isArray(liveNeural.generative_slot_names)
      ? liveNeural.generative_slot_names
      : [];
    for (const selId of ["pb-pin-strategy", "an-f-strategy"]) {
      const selEl = $(selId);
      if (selEl && genHybrids.length > 0) {
        const existing = new Set(Array.from(selEl.options).map((o) => o.value));
        for (const gh of genHybrids) {
          if (gh && !existing.has(gh)) {
            const opt = document.createElement("option");
            opt.value = gh;
            opt.textContent = `${gh} (Generative 4-Phase)`;
            selEl.insertBefore(opt, selEl.options[1] || null);
          }
        }
      }
    }

    const mVer = liveNeural.version || ml.model_version || 1;
    const mSrc = liveNeural.source || ml.source || "physics_prior";
    const mSamples = ml.trained_samples ?? liveNeural.trained_samples ?? 0;
    const mScore =
      adv.overall_evasion_score_pct ??
      ml.evasion_score_pct ??
      ml.etc_mimicry_score_pct ??
      liveNeural.etc_mimicry_score_pct ??
      94;
    const mPsd = adv.psd_entropy_score_pct ?? 95;
    const mDrift =
      adv.temporal_drift_score_pct ??
      (typeof adv.temporal_autocorr_risk_pct === "number"
        ? Math.max(0, 100 - adv.temporal_autocorr_risk_pct)
        : 95);
    const mHhi = ml.monoculture_hhi_pct ?? adv.overall_leakage_risk_pct ?? 0;
    const mWaves = Array.isArray(corr.waves) ? corr.waves.length : 0;
    const mInfs = liveNeural.inferences_total || 0;
    const mRots = liveNeural.ensemble_rotations_total || 0;
    const mCp = ml.change_points_applied || 0;

    if ($("pb-ml-ver")) {
      $("pb-ml-ver").textContent = `v${mVer} · ${mSrc}`;
    }
    if ($("pb-ml-inf")) {
      const genTxt = genHybrids.length > 0 ? ` · gen: ${genHybrids.slice(0, 2).join(", ")}` : "";
      $("pb-ml-inf").textContent =
        tr(
          `L1 inferences: ${fmtInt(mInfs)} · samples: ${fmtInt(mSamples)}`,
          `L1-выводов: ${fmtInt(mInfs)} · выборка: ${fmtInt(mSamples)}`
        ) + genTxt;
    }
    if ($("pb-ml-mimicry")) {
      $("pb-ml-mimicry").textContent = `${mScore}%`;
      $("pb-ml-mimicry").className =
        "pb-ws-val " + (mScore >= 85 ? "accent-green" : "accent-amber");
    }
    if ($("pb-ml-hhi")) {
      $("pb-ml-hhi").textContent = tr(
        `PSD entropy: ${mPsd}% · Temporal drift: ${mDrift}% · HHI: ${mHhi}%`,
        `PSD-энтропия: ${mPsd}% · Темп. дрейф: ${mDrift}% · HHI: ${mHhi}%`
      );
    }
    if ($("pb-ml-rotations")) {
      $("pb-ml-rotations").textContent = tr(
        `${fmtInt(mRots)} shifts · ${fmtInt(mWaves)} cross-ASN waves`,
        `${fmtInt(mRots)} ротаций · ${fmtInt(mWaves)} кросс-ASN волн`
      );
    }
    if ($("pb-ml-cp")) {
      $("pb-ml-cp").textContent = tr(
        `Pre-change-point stale rows truncated: ${fmtInt(mCp)}`,
        `Отсечено устаревших строк до change-point: ${fmtInt(mCp)}`
      );
    }

    if ($("pb-autosync-toggle") && typeof cfg.auto_sync_enabled === "boolean") {
      $("pb-autosync-toggle").checked = cfg.auto_sync_enabled;
    }
    if ($("pb-min-samples") && cfg.min_samples) {
      $("pb-min-samples").value = String(cfg.min_samples);
    }
    if ($("pb-sync-interval") && cfg.sync_interval_secs) {
      $("pb-sync-interval").value = String(cfg.sync_interval_secs);
    }
    if ($("pb-hwm-badge")) {
      $("pb-hwm-badge").textContent = tr(
        `Reflex HWM cursor: ${fmtInt(rec.based_on_dec_hwm ?? active.based_on_dec_hwm ?? 0)}`,
        `Учтено решений рефлекса: ${fmtInt(rec.based_on_dec_hwm ?? active.based_on_dec_hwm ?? 0)}`
      );
    }

    const activeRules = Array.isArray(active.rules) ? active.rules : [];
    const recRules = Array.isArray(rec.rules) ? rec.rules : [];
    const activeByCidr = new Map(activeRules.map((r) => [r.cidr, r]));

    const effGlobalPref =
      rec.global_preferred_strategy || active.global_preferred_strategy || null;
    const effGlobalMask =
      rec.global_allowed_mask || active.global_allowed_mask || 0x0fff;
    const shownRulesForCounts = recRules.length > 0 ? recRules : activeRules;
    const bgpRulesCnt = shownRulesForCounts.filter(
      (r) => r.rule_scope === "bgp_umbrella"
    ).length;
    const sub24RulesCnt = shownRulesForCounts.length - bgpRulesCnt;
    if ($("pb-global-pref")) {
      $("pb-global-pref").textContent = effGlobalPref
        ? `★ ${effGlobalPref}`
        : tr("Auto-Calibration (UCB1)", "Авто-калибровка (UCB1)");
    }
    if ($("pb-global-mask")) {
      $("pb-global-mask").textContent = tr(
        `Global pool for unseen ASNs: ${formatMaskShort(effGlobalMask)}`,
        `Глобальный пул для новых AS: ${formatMaskShort(effGlobalMask)}`
      );
    }
    if ($("pb-bgp-count")) {
      $("pb-bgp-count").textContent = `${fmtInt(bgpRulesCnt)} BGP Umbrella`;
    }
    if ($("pb-sub24-count")) {
      $("pb-sub24-count").textContent = tr(
        `${fmtInt(sub24RulesCnt)} exact /24 & pins`,
        `${fmtInt(sub24RulesCnt)} точных /24 и пинов`
      );
    }

    const fmtScopeBadge = (r) => {
      if (r.operator_pinned || r.rule_scope === "operator_pin") {
        return `<span class="tag tag-ban">📌 ${esc(tr("PIN", "ПИН"))}</span>`;
      }
      if (r.rule_scope === "bgp_umbrella") {
        return `<span class="tag tag-warn" title="${esc(
          tr(
            "Tier 2: BGP Umbrella supernet covering new carrier /24s",
            "Уровень 2: BGP Umbrella для всех новых /24 оператора"
          )
        )}">🌐 BGP UMBRELLA</span>`;
      }
      return `<span class="tag tag-audit" title="${esc(
        tr("Tier 1: Exact subnet policy", "Уровень 1: Точное правило подсети")
      )}">📍 /24 SUBNET</span>`;
    };

    if ($("pb-active-tbody")) {
      $("pb-active-tbody").innerHTML =
        activeRules.length === 0
          ? `<tr><td colspan="4" class="empty-cell">${esc(
              tr(
                "No active Playbook rules — kernel is running autonomous 12-arm UCB1 + Causal DAG",
                "Активных правил нет — ядро использует 12-рукий UCB1 + Каузальный DAG"
              )
            )}</td></tr>`
          : activeRules
              .map((r) => {
                const fl = r.country ? countryFlag(r.country) : "";
                const bgp =
                  r.bgp_prefix && r.bgp_prefix !== r.cidr ? ` · BGP ${r.bgp_prefix}` : "";
                const asnTxt =
                  r.asn > 0
                    ? `${fl}${r.country ? r.country + " · " : ""}AS${r.asn} ${r.as_org || ""}${bgp}`
                    : `${fl}${r.country || ""}${bgp}`;
                const ttlRem =
                  r.operator_pinned && !r.expires_unix_ms
                    ? tr("PIN · permanent", "ПИН · бессрочно")
                    : r.expires_unix_ms > Date.now()
                    ? `TTL ${fmtDuration(Math.floor((r.expires_unix_ms - Date.now()) / 1000))}`
                    : tr("48h", "48ч");
                return `<tr>
                  <td>${fmtScopeBadge(r)} <code>${esc(r.cidr)}</code><div class="geo-subline">${esc(
                  asnTxt
                )}</div></td>
                  <td>
                    ${formatRuleEnsembleHtml(r)}
                    ${r.force_128k_boost ? `<span class="tag tag-warn">128K</span>` : ""}
                  </td>
                  <td><span class="tag ${r.operator_pinned ? "tag-ban" : "tag-fastpath"}">${esc(
                  ttlRem
                )}</span></td>
                  <td><button type="button" class="btn-mini" data-del-pb-cidr="${esc(
                    r.cidr
                  )}">${esc(tr("Remove", "Удалить"))}</button></td>
                </tr>`;
              })
              .join("");
    }

    const serializeEnsembleSig = (arr) =>
      Array.isArray(arr)
        ? arr.map((s) => `${s.profile || ""}:${Number(s.weight_pct || 0)}`).join(",")
        : "";
    const serializeKnobsSig = (k) =>
      k
        ? `${k.synack_win_min || 0}:${k.synack_win_max || 0}:${k.pace_scale_pct || 0}:${
            k.shaping_budget_kib || 0
          }:${k.decoy_ttl_margin || 0}:${k.sni_cut_offset || 0}:${k.frame_profile || 0}:${
            k.jitter_pct || 0
          }`
        : "";
    const playbookRulesEqual = (a, b) =>
      Boolean(a && b) &&
      (a.preferred_strategy || "") === (b.preferred_strategy || "") &&
      Number(a.allowed_strategies_mask || 0) === Number(b.allowed_strategies_mask || 0) &&
      Boolean(a.force_128k_boost) === Boolean(b.force_128k_boost) &&
      Number(a.canary_pct || 0) === Number(b.canary_pct || 0) &&
      String(a.viterbi_regime || "") === String(b.viterbi_regime || "") &&
      String(a.quic_profile || "") === String(b.quic_profile || "") &&
      serializeEnsembleSig(a.ensemble) === serializeEnsembleSig(b.ensemble) &&
      serializeKnobsSig(a.knobs_hint) === serializeKnobsSig(b.knobs_hint);

    let diffCount = 0;
    for (const r of recRules) {
      const cur = activeByCidr.get(r.cidr);
      if (!playbookRulesEqual(cur, r)) {
        diffCount += 1;
      }
    }
    if (
      rec.global_preferred_strategy &&
      rec.global_preferred_strategy !== active.global_preferred_strategy
    ) {
      diffCount += 1;
    }
    lastKnownPbDiffs = diffCount;
    updateAnalyticsNavBadge(true);
    if ($("an-subtab-pb-badge")) {
      $("an-subtab-pb-badge").textContent = diffCount > 0 ? `↻ ${diffCount}` : String(activeRules.length);
      $("an-subtab-pb-badge").className = diffCount > 0 ? "pill-count warn" : "pill-count";
    }
    if ($("pb-rec-meta")) {
      $("pb-rec-meta").textContent = tr(
        `Synthesized rules: ${fmtInt(recRules.length)} (BGP: ${fmtInt(bgpRulesCnt)}, /24: ${fmtInt(
          sub24RulesCnt
        )}) · kernel diffs: ${fmtInt(diffCount)}`,
        `Сформировано правил: ${fmtInt(recRules.length)} (BGP: ${fmtInt(bgpRulesCnt)}, /24: ${fmtInt(
          sub24RulesCnt
        )}) · отличий от ядра: ${fmtInt(diffCount)}`
      );
    }
    if ($("pb-rec-tbody")) {
      $("pb-rec-tbody").innerHTML =
        recRules.length === 0
          ? `<tr><td colspan="7" class="empty-cell">${esc(
              tr(
                "Insufficient sample volume for new rules (lower 'Min Samples' to inspect sparse subnets)",
                "Недостаточно выборки для новых правил (уменьшите порог «Мин. выборка» для просмотра малых подсетей)"
              )
            )}</td></tr>`
          : recRules
              .map((r) => {
                const fl = r.country ? countryFlag(r.country) : "";
                const bgpBadge =
                  r.bgp_prefix && r.bgp_prefix !== r.cidr
                    ? `<div class="an-bgp-badges"><span class="an-bgp-pill">BGP ${esc(
                        r.bgp_prefix
                      )}</span></div>`
                    : "";
                const cur = activeByCidr.get(r.cidr);
                let statusHtml =
                  r.rule_scope === "bgp_umbrella"
                    ? `<span class="tag tag-warn">🌐 ${esc(tr("New BGP Supernet", "Новый BGP блок"))}</span>`
                    : `<span class="tag tag-warn">⚡ ${esc(tr("New Subnet", "Новая подсеть"))}</span>`;
                if (cur) {
                  if (cur.operator_pinned) {
                    statusHtml = `<span class="tag tag-ban">📌 ${esc(
                      tr("Manual Pin", "Ручной пин")
                    )} (${esc(cur.preferred_strategy || "pool")})</span>`;
                  } else if (playbookRulesEqual(cur, r)) {
                    statusHtml = `<span class="tag tag-fastpath">✓ ${esc(
                      tr("Synced in Kernel", "Активно в ядре")
                    )}</span>`;
                  } else {
                    const curLbl = cur.preferred_strategy || "pool";
                    const nextLbl = r.preferred_strategy || "pool";
                    const diffHint =
                      curLbl === nextLbl
                        ? `${nextLbl} (${tr("ensemble/knobs", "ансамбль/knobs")})`
                        : `${curLbl} → ${nextLbl}`;
                    statusHtml = `<span class="tag tag-warn">↻ ${esc(diffHint)}</span>`;
                  }
                }
                return `<tr>
                  <td>${fmtScopeBadge(r)} <code>${esc(r.cidr)}</code>${bgpBadge}</td>
                  <td>${
                    r.asn > 0
                      ? `${esc(fl)}${esc(r.country ? r.country + " · " : "")}AS${r.asn} · ${esc(
                          r.as_org || "—"
                        )}`
                      : esc(fmtFlagCountry(r.country))
                  }</td>
                  <td>${formatRuleEnsembleHtml(r)}</td>
                  <td><code>${esc(formatMaskShort(r.allowed_strategies_mask))}</code></td>
                  <td>${r.force_128k_boost ? `<span class="tag tag-warn">128 KiB</span>` : "—"}</td>
                  <td>${fmtInt(r.sample_count)} ${esc(tr("sessions", "сессий"))} · <b>${Number(
                  r.win_rate_pct ?? 100
                ).toFixed(1)}%</b></td>
                  <td>${statusHtml}</td>
                </tr>`;
              })
              .join("");
    }
  }

  // Под-вкладки раздела Аналитика и 1-клик быстрые сценарии расследования (P1-1)
  $("an-subnav")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-an-subtab]");
    if (!btn) return;
    activateAnalyticsSubtab(btn.dataset.anSubtab);
  });

  $("an-quick-presets")?.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-an-preset]");
    if (!btn) return;
    const preset = btn.dataset.anPreset;
    if ($("an-f-asn")) $("an-f-asn").value = "";
    if ($("an-f-country")) $("an-f-country").value = "";
    if ($("an-f-subnet")) $("an-f-subnet").value = "";
    if ($("an-f-sni")) $("an-f-sni").value = "";
    if ($("an-f-os")) $("an-f-os").value = "";
    if ($("an-f-strategy")) $("an-f-strategy").value = "";

    if (preset === "degraded_asn") {
      if ($("an-f-scope")) $("an-f-scope").value = "anomalies";
      if ($("an-f-groupby")) $("an-f-groupby").value = "asn";
    } else if (preset === "freezes_h7") {
      if ($("an-f-scope")) $("an-f-scope").value = "kind:byte_budget_freeze";
      if ($("an-f-groupby")) $("an-f-groupby").value = "asn";
    } else if (preset === "rst_fin") {
      if ($("an-f-scope")) $("an-f-scope").value = "kind:spoofed_rst";
      if ($("an-f-groupby")) $("an-f-groupby").value = "ttl_clusters";
    } else if (preset === "new_h14_18") {
      if ($("an-f-scope")) $("an-f-scope").value = "anomalies";
      if ($("an-f-groupby")) $("an-f-groupby").value = "subnet";
    } else if (preset === "strategies_cmp") {
      if ($("an-f-scope")) $("an-f-scope").value = "clients";
      if ($("an-f-groupby")) $("an-f-groupby").value = "strategy";
    } else if (preset === "scanners") {
      if ($("an-f-scope")) $("an-f-scope").value = "scanners";
      if ($("an-f-groupby")) $("an-f-groupby").value = "scanner_sigs";
    }
    anAutoSwitchedGroupBy = false;
    activateAnalyticsSubtab("explorer");
    executeAnalyticsQuery();
  });

  $("an-f-groupby")?.addEventListener("change", () => {
    anAutoSwitchedGroupBy = false;
  });

  // Обработчики конструктора запросов и Playbook
  $("an-period-presets")?.addEventListener("click", (e) => {
    const btn = e.target.closest(".seg-btn");
    if (!btn) return;
    document
      .querySelectorAll("#an-period-presets .seg-btn")
      .forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    analyticsPeriodHours = Number(btn.dataset.hours || 0);
  });

  $("an-query-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    executeAnalyticsQuery();
  });

  $("btn-an-reset")?.addEventListener("click", () => {
    if ($("an-f-asn")) $("an-f-asn").value = "";
    if ($("an-f-country")) $("an-f-country").value = "";
    if ($("an-f-subnet")) $("an-f-subnet").value = "";
    if ($("an-f-sni")) $("an-f-sni").value = "";
    if ($("an-f-os")) $("an-f-os").value = "";
    if ($("an-f-strategy")) $("an-f-strategy").value = "";
    if ($("an-f-scope")) $("an-f-scope").value = "clients";
    if ($("an-f-groupby")) $("an-f-groupby").value = "asn";
    anAutoSwitchedGroupBy = false;
  });

  $("btn-an-export-jsonl")?.addEventListener("click", () => exportAnalyticsSlice("jsonl"));
  $("btn-an-export-csv")?.addEventListener("click", () => exportAnalyticsSlice("csv"));
  $("btn-an-export-jsonl-2")?.addEventListener("click", () => exportAnalyticsSlice("jsonl"));
  $("btn-an-export-csv-2")?.addEventListener("click", () => exportAnalyticsSlice("csv"));
  $("btn-an-refresh-facets")?.addEventListener("click", () => loadAnalyticsFacets(true));

  $("btn-an-sync-now")?.addEventListener("click", async () => {
    try {
      const resp = await apiFetch("/api/analytics/sync", { method: "POST" });
      const body = await resp.json();
      if (!resp.ok) {
        showToast(body.error || tr("Segment sync failed", "Ошибка синхронизации сегментов"));
        return;
      }
      const rows = body?.ingest?.forensic_rows_ingested || 0;
      const decs = body?.ingest?.decision_rows_ingested || 0;
      showToast(
        tr(
          `Segments ingested to ClickHouse (+${fmtInt(rows)} events, +${fmtInt(decs)} dec)`,
          `Сегменты загружены в ClickHouse (+${fmtInt(rows)} событий, +${fmtInt(decs)} dec)`
        )
      );
      await Promise.all([refreshDashboard(), loadAnalyticsFacets(false)]);
    } catch (_) {
      showToast(tr("Failed to synchronize segments", "Не удалось синхронизировать сегменты"));
    }
  });

  $("btn-pb-refresh")?.addEventListener("click", () => loadPlaybookBundle(true));

  $("btn-ml-train-push")?.addEventListener("click", async () => {
    try {
      const resp = await apiFetch("/api/analytics/ml/train-push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const res = await resp.json();
      if (!resp.ok) {
        showToast(res.error || tr("Failed to train/push Int8 ML model", "Ошибка обучения/заливки Int8 ML"));
        return;
      }
      showToast(
        tr(
          `Int8 ML v${res.model_version} pushed to Frontier (${fmtInt(res.trained_samples || 0)} samples · ETC mimicry ${res.etc_mimicry_score_pct}%)`,
          `Int8 ML v${res.model_version} залита во Frontier (выборка: ${fmtInt(res.trained_samples || 0)} · ETC мимикрия ${res.etc_mimicry_score_pct}%)`
        )
      );
      await Promise.all([loadPlaybookBundle(false), refreshDashboard()]);
    } catch (_) {
      showToast(tr("Int8 ML push error", "Сбой заливки Int8 ML"));
    }
  });

  $("btn-pb-apply-rec")?.addEventListener("click", async () => {
    try {
      const rec = lastPlaybookBundle?.recommendations;
      const body =
        rec && Array.isArray(rec.rules) ? JSON.stringify(rec) : "{}";
      const resp = await apiFetch("/api/analytics/playbook/apply?preserve_pins=true", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
      });
      const res = await resp.json();
      if (!resp.ok) {
        showToast(res.error || tr("Failed to apply Playbook", "Ошибка применения Playbook"));
        return;
      }
      showToast(
        tr(
          `Playbook v${res.version} applied to Frontier (${(res.rules || []).length} rules)`,
          `Playbook v${res.version} применён во Frontier (правил: ${(res.rules || []).length})`
        )
      );
      await Promise.all([loadPlaybookBundle(false), refreshDashboard()]);
    } catch (_) {
      showToast(tr("Playbook apply error", "Сбой применения Playbook"));
    }
  });

  $("btn-pb-save-cfg")?.addEventListener("click", async () => {
    try {
      const payload = {
        auto_sync_enabled: Boolean($("pb-autosync-toggle")?.checked),
        min_samples: Number($("pb-min-samples")?.value || 50),
        sync_interval_secs: Number($("pb-sync-interval")?.value || 900),
        lookback_hours: 72,
      };
      const resp = await apiFetch("/api/analytics/playbook/config", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!resp.ok) {
        showToast(tr("Failed to save Auto-Sync settings", "Не удалось сохранить настройки Auto-Sync"));
        return;
      }
      showToast(
        payload.auto_sync_enabled
          ? tr("Playbook Auto-Sync enabled", "Включён автопилот Auto-Sync Playbook")
          : tr("Advisory Playbook manual mode enabled", "Включён ручной режим Advisory Playbook")
      );
      await Promise.all([loadPlaybookBundle(false), refreshDashboard()]);
    } catch (_) {
      showToast(tr("Error saving Playbook mode", "Ошибка сохранения режима Playbook"));
    }
  });

  $("btn-pb-add-pin")?.addEventListener("click", async () => {
    const cidr = ($("pb-pin-cidr")?.value || "").trim();
    const strat = $("pb-pin-strategy")?.value || "record_guillotine";
    const quicProf = ($("pb-pin-quic")?.value || "").trim() || null;
    const boost = Boolean($("pb-pin-boost")?.checked);
    if (!cidr) {
      showToast(tr("Enter an IP or CIDR to pin", "Укажите IP или подсеть CIDR для закрепления"));
      return;
    }
    const cur = lastPlaybookBundle?.active || { source: "operator", rules: [] };
    const rules = (Array.isArray(cur.rules) ? cur.rules : []).filter(
      (r) => r.cidr !== cidr
    );
    const stratIdx = STRATEGY_NAMES_12.indexOf(strat);
    const maskForPin = stratIdx >= 0 ? 1 << stratIdx : 0x0fff;
    rules.unshift({
      cidr,
      rule_scope: "operator_pin",
      asn: 0,
      as_org: "Operator Pin",
      allowed_strategies_mask: maskForPin,
      preferred_strategy: strat,
      quic_profile: quicProf,
      force_128k_boost: boost,
      operator_pinned: true,
      expires_unix_ms: 0,
      sample_count: 0,
      win_rate_pct: 100.0,
    });
    const nextPb = {
      version: 0,
      based_on_dec_hwm: cur.based_on_dec_hwm || 0,
      source: "operator",
      global_allowed_mask: cur.global_allowed_mask || 0x0fff,
      global_preferred_strategy: cur.global_preferred_strategy || null,
      rules,
    };
    const resp = await apiFetch("/api/analytics/playbook/apply?preserve_pins=false", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(nextPb),
    });
    const body = await resp.json();
    if (!resp.ok) {
      showToast(body.error || tr("Invalid CIDR for pin", "Некорректный CIDR для пина"));
      return;
    }
    if ($("pb-pin-cidr")) $("pb-pin-cidr").value = "";
    showToast(
      tr(`Pin ${cidr} → ${strat} saved to playbook.json`, `Пин ${cidr} → ${strat} сохранён в playbook.json`)
    );
    await Promise.all([loadPlaybookBundle(false), refreshDashboard()]);
  });

  $("btn-pb-clear")?.addEventListener("click", async (e) => {
    if (!armTwoStepConfirm(e.currentTarget, tr("Confirm clear?", "Подтвердить очистку?"))) {
      return;
    }
    const cur = lastPlaybookBundle?.active || { rules: [] };
    const pinsOnly = (Array.isArray(cur.rules) ? cur.rules : []).filter(
      (r) => r.operator_pinned
    );
    const resp = await apiFetch("/api/analytics/playbook/apply?preserve_pins=false", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        version: 0,
        based_on_dec_hwm: cur.based_on_dec_hwm || 0,
        source: "operator",
        global_allowed_mask: 0x0fff,
        global_preferred_strategy: null,
        rules: pinsOnly,
      }),
    });
    if (resp.ok) {
      showToast(
        tr("Auto-rules cleared (manual pins preserved)", "Авто-правила очищены (ручные пины сохранены)")
      );
      await Promise.all([loadPlaybookBundle(false), refreshDashboard()]);
    }
  });

  $("pb-active-tbody")?.addEventListener("click", async (e) => {
    const delBtn = e.target.closest("[data-del-pb-cidr]");
    if (!delBtn) return;
    const targetCidr = delBtn.getAttribute("data-del-pb-cidr");
    const cur = lastPlaybookBundle?.active || { rules: [] };
    const nextRules = (Array.isArray(cur.rules) ? cur.rules : []).filter(
      (r) => r.cidr !== targetCidr
    );
    const resp = await apiFetch("/api/analytics/playbook/apply?preserve_pins=false", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        version: 0,
        based_on_dec_hwm: cur.based_on_dec_hwm || 0,
        source: "operator",
        global_allowed_mask: cur.global_allowed_mask || 0x0fff,
        global_preferred_strategy: cur.global_preferred_strategy || null,
        rules: nextRules,
      }),
    });
    if (resp.ok) {
      showToast(tr(`Rule ${targetCidr} removed`, `Правило ${targetCidr} удалено`));
      await Promise.all([loadPlaybookBundle(false), refreshDashboard()]);
    }
  });

  $("btn-an-toggle-subnets")?.addEventListener("click", () => {
    anRevealAllSubnets = !anRevealAllSubnets;
    if (!anRevealAllSubnets) anExpandedGroups.clear();
    $("btn-an-toggle-subnets").textContent = anRevealAllSubnets
      ? tr("Collapse Subnets", "Свернуть подсети")
      : tr("Expand All Subnets", "Раскрыть все подсети");
    if (lastAnalyticsRes) renderGroupedTableRows(lastAnalyticsRes);
  });

  $("tab-analytics")?.addEventListener("click", (e) => {
    const grpBtn = e.target.closest("[data-an-toggle-grp]");
    if (grpBtn) {
      const k = grpBtn.getAttribute("data-an-toggle-grp");
      if (anExpandedGroups.has(k)) anExpandedGroups.delete(k);
      else anExpandedGroups.add(k);
      if (lastAnalyticsRes) renderGroupedTableRows(lastAnalyticsRes);
      return;
    }

    const pinBtn = e.target.closest("[data-an-pin-sub]");
    if (pinBtn) {
      const cidr = pinBtn.getAttribute("data-an-pin-sub") || "";
      const st = pinBtn.getAttribute("data-an-pin-strat") || "";
      activateAnalyticsSubtab("playbook");
      if ($("pb-pin-cidr")) {
        $("pb-pin-cidr").value = cidr;
        if (st && st !== "—" && $("pb-pin-strategy")) {
          $("pb-pin-strategy").value = st;
        }
        $("pb-pin-cidr").scrollIntoView({ behavior: "smooth", block: "center" });
        $("pb-pin-cidr").focus();
        showToast(
          tr(`Subnet ${cidr} populated into Playbook pin`, `Подсеть ${cidr} подставлена в ручной пин Playbook`)
        );
      }
      return;
    }

    const subBtn = e.target.closest("[data-an-filter-sub]");
    if (subBtn) {
      const cidr = subBtn.getAttribute("data-an-filter-sub") || "";
      if ($("an-f-subnet")) {
        $("an-f-subnet").value = cidr;
        executeAnalyticsQuery();
      }
      return;
    }

    const asnBtn = e.target.closest("[data-an-filter-asn]");
    if (asnBtn) {
      const asn = asnBtn.getAttribute("data-an-filter-asn") || "";
      if ($("an-f-asn")) {
        $("an-f-asn").value = asn;
        if ($("an-f-groupby")) {
          $("an-f-groupby").value = "subnet";
          anAutoSwitchedGroupBy = true;
        }
        executeAnalyticsQuery();
      }
      return;
    }

    const kindBtn = e.target.closest("[data-an-filter-kind]");
    if (kindBtn) {
      const kind = kindBtn.getAttribute("data-an-filter-kind") || "";
      const scopeSel = $("an-f-scope");
      if (scopeSel) {
        const optVal = `kind:${kind}`;
        const hasOpt = Array.from(scopeSel.options).some((o) => o.value === optVal);
        if (hasOpt) {
          scopeSel.value = optVal;
        } else if (
          [
            "stateless_syn_scanner",
            "cloaked_probe",
            "scanner_payload",
            "correlated_followup_probe",
            "incomplete_ch_drip",
            "undersized_quic_initial",
          ].includes(kind)
        ) {
          scopeSel.value = "scanners";
        } else if (kind === "handshake_ok") {
          scopeSel.value = "clients";
        } else {
          scopeSel.value = "anomalies";
        }
        executeAnalyticsQuery();
      }
    }
  });

  async function refreshDashboard(forceTables = true) {
    if (!sessionActive || jwtRole === "none") return;
    try {
      const resp = await apiFetch(`/api/dashboard?points=${maxPoints}`);
      if (resp.ok) {
        const data = await resp.json();
        renderDashboard(data, forceTables);
      }
    } catch (_) {}
  }

  async function tickJwtSession() {
    if (!sessionActive) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const rem = jwtExp - nowSec;
    if (rem <= 0) {
      setLoggedOut();
      return;
    }
    $("jwt-ttl").textContent = fmtDuration(rem);
    if (rem < 900) {
      try {
        const r = await apiFetch("/api/auth/refresh", { method: "POST" });
        if (r.ok) {
          const fresh = await r.json();
          setLoggedIn(fresh);
        }
      } catch (_) {}
    }
  }

  function applyLocale(lang) {
    captureEnglishDefaultsOnce();
    currentLang = lang === "ru" ? "ru" : "en";
    document.documentElement.lang = currentLang;
    document.title =
      currentLang === "ru"
        ? "FRONTIER · Защита сетевого периметра L3/L4 и целостность сессий"
        : "FRONTIER · L3/L4 Perimeter Defense & Session Integrity Console";

    const dictText = currentLang === "ru" ? RU_DOM : EN_DOM_TEXT;
    const dictHtml = currentLang === "ru" ? RU_HTML : EN_DOM_HTML;
    const dictPh = currentLang === "ru" ? RU_PH : EN_DOM_PH;
    const dictTitle = currentLang === "ru" ? RU_TITLE : EN_DOM_TITLE;

    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (dictText[k] != null) el.textContent = dictText[k];
    });
    document.querySelectorAll("[data-i18n-html]").forEach((el) => {
      const k = el.getAttribute("data-i18n-html");
      if (dictHtml[k] != null) el.innerHTML = dictHtml[k];
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const k = el.getAttribute("data-i18n-placeholder");
      if (dictPh[k] != null) el.setAttribute("placeholder", dictPh[k]);
    });
    document.querySelectorAll("[data-i18n-title]").forEach((el) => {
      const k = el.getAttribute("data-i18n-title");
      if (dictTitle[k] != null) el.setAttribute("title", dictTitle[k]);
    });
    document.querySelectorAll("[data-lang-toggle]").forEach((btn) => {
      btn.textContent = currentLang.toUpperCase();
    });

    if ($("oidc-btn-label")) {
      $("oidc-btn-label").textContent =
        !lastOidcProviderName || lastOidcProviderName.toUpperCase() === "OIDC"
          ? tr("Sign in with OIDC", "Войти по OIDC")
          : tr(`Sign in with ${lastOidcProviderName}`, `Войти через ${lastOidcProviderName}`);
    }
    updateLiveIndicator();
    document.querySelectorAll("[data-toggle-all-ips]").forEach((b) => {
      b.textContent = revealAllIps
        ? tr("Collapse to Subnets", "Свернуть в подсети")
        : tr("Expand All IPs", "Раскрыть все IP");
    });
    if ($("btn-an-toggle-subnets")) {
      $("btn-an-toggle-subnets").textContent = anRevealAllSubnets
        ? tr("Collapse Subnets", "Свернуть подсети")
        : tr("Expand All Subnets", "Раскрыть все подсети");
    }

    applyRbacPermissions(jwtRole);
    syncChartSeriesLabels();
    if (lastFacetsPayload) renderFacetsSelects(lastFacetsPayload);
    if (lastDashboard) renderDashboard(lastDashboard, true);
    if (lastAnalyticsRes) renderAnalyticsQueryResult(lastAnalyticsRes);
    if (lastPlaybookBundle) renderPlaybookBundle(lastPlaybookBundle);
    tickJwtSession();
  }

  (async () => {
    applyLocale(currentLang);
    if ($("an-f-groupby")) $("an-f-groupby").value = "asn";
    const params = new URLSearchParams(window.location.search);
    const authErr = params.get("auth_error");
    if (authErr) {
      const errEl = $("login-error");
      if (errEl) {
        errEl.textContent = authErr;
        errEl.classList.remove("hidden");
      }
      if (window.history && window.history.replaceState) {
        window.history.replaceState({}, document.title, window.location.pathname);
      }
    }

    await loadAuthProviders();

    try {
      const r = await fetch("/api/auth/me", {
        credentials: "same-origin",
        headers: jwtToken ? { Authorization: `Bearer ${jwtToken}` } : {},
      });
      if (r.ok) {
        const me = await r.json();
        setLoggedIn({
          user: me.user,
          role: me.role || "none",
          exp: me.exp,
          auth: me.auth || "local",
        });
        if (jwtRole !== "none") {
          await refreshDashboard();
        }
      } else {
        setLoggedOut();
      }
    } catch (_) {
      setLoggedOut();
    }

    setInterval(() => {
      if (!paused && sessionActive && !sseConnected) refreshDashboard(false);
      tickJwtSession();
    }, 2000);
  })();
})();
