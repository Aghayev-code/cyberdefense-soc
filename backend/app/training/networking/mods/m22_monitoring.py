"""Module 22: Network Monitoring & Detection (new material: network security monitoring architecture and data types, Security Onion,
Zeek logs (conn, dns, http, ssl, files, notice) and uid pivoting, conn_state, Suricata eve.json alerts, threat intelligence, IOCs and the
pyramid of pain, alert triage and verdicts, false-positive handling and tuning, beacon detection and JA3/JA4). All logs, alerts and
packets are synthetic; 203.0.113.0/24 and 198.51.100.0/24 are documentation ranges and *.example domains are reserved."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.model import P
from app.training.networking.track import Soc, TrackModule

NSM = L(
    "nsm", "Şəbəkə təhlükəsizliyi monitorinqi (NSM) arxitekturası",
    "NSM — şəbəkə trafikini toplamaq, analiz etmək və hadisələri aşkarlamaq prosesi. Sensorlar SPAN/TAP-dan trafik alır; Zeek tranzaksiya logları, Suricata alertlər, Stenographer/Arkime tam PCAP yaradır; hamısı SIEM-ə (Elastic, Splunk, Sentinel) göndərilir.",
    [
        S("Data növləri",
          "Hər data növü fərqli sual cavablandırır və fərqli yaddaş tələb edir. Adətən: alertlər və tranzaksiya logları aylarla, tam PCAP isə günlərlə saxlanılır.",
          table=[["Data", "Alət", "Nə verir?", "Həcm"], ["Tam PCAP", "Arkime, Stenographer, Wireshark", "Hər bayt — son sübut", "Çox böyük"], ["Session/flow", "NetFlow, Zeek conn.log", "Kim kimlə, nə qədər", "Kiçik"],
                 ["Tranzaksiya", "Zeek dns/http/ssl/files", "Protokol detalları (domen, URI, SNI, hash)", "Orta"], ["Alert", "Suricata, Snort", "Məlum nümunəyə uyğunluq", "Kiçik"], ["Çıxarılmış məzmun", "Zeek files, Suricata filestore", "Fayllar, hash-lər", "Dəyişkən"]]),
        S("Security Onion və sensor yerləşdirilməsi",
          "Security Onion — Zeek, Suricata, Elastic, dashboard-lar və case management-i birləşdirən pulsuz NSM platformasıdır. Sensor harada? Internet çıxışında (NAT-dan əvvəl daxili IP-ləri görmək üçün NAT-ın daxili tərəfində), data center/server seqmentində, DMZ-də. Şərq-qərb (daxili) trafik üçün core switch SPAN-ı.",
          "NSM — xəstəxana monitorları kimidir: ürək ritmi (flow), analizlər (tranzaksiya), həyəcan siqnalı (alert) və lazım gələndə tam rentgen (PCAP).",
          note="Sensor NAT-dan sonra (xarici tərəfdə) qoyulsa, bütün daxili host-lar bir xarici IP kimi görünəcək və infeksiyalı host-u tapmaq olmayacaq.", kind="warn"),
    ],
    [
        Q("q1", "Hansı data növü \"hansı domenə hansı URI ilə sorğu gedib?\" sualına cavab verir?", ["NetFlow", "Zeek http.log/dns.log", "Alert", "CPU qrafiki"], 1, "Tranzaksiya logları."),
        Q("q2", "Sensoru NAT-ın xarici tərəfinə qoymağın problemi?", ["Sürət", "Daxili host-lar ayrılmır — hamısı bir IP kimi görünür", "Şifrələmə", "Heç biri"], 1, "NAT ünvanları gizlədir."),
        Q("q3", "Tam PCAP niyə adətən qısa müddət saxlanılır?", ["Lazımsızdır", "Həcmi çox böyükdür", "Qanunsuzdur", "Oxunmur"], 1, "Disk məhduddur."),
    ],
    [PT("t22-a", "PT-də SPAN və \"sensor\" yerləşdirmə", "lim", [
        ("do", "Topologiya: SW1, iki PC, server və \"Sniffer\" cihazı (End Devices → Sniffer)."),
        ("cmd", "SW1(config)# monitor session 1 source interface fa0/1 both"), ("cmd", "SW1(config)# monitor session 1 destination interface fa0/24"),
        ("do", "Sniffer-i fa0/24-ə qoşun, GUI-də capture edin; PC1 → server ping/HTTP."),
        ("look", "Sniffer PC1-in trafikini görür; SPAN-sız portda isə yalnız broadcast."),
    ], "SPAN-ın sensor üçün necə trafik verdiyini görmək.", "PT Sniffer yalnız sadə PDU siyahısı göstərir — Zeek/Suricata analizi bu platformanın sintetik logları ilə edilir.")],
)

ZEEK = L(
    "zeek", "Zeek logları və uid ilə pivot",
    "Zeek hər əlaqə üçün conn.log yazır və protokolu tanıyırsa, ayrıca dns.log, http.log, ssl.log, files.log, smb_files.log və s. Bütün loglar eyni uid ilə bağlıdır: conn.log-dakı uid → həmin sessiyanın http.log sətri → files.log-dakı fayl hash-i.",
    [
        S("conn.log sahələri",
          "Əsas sahələr: ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, service, duration, orig_bytes, resp_bytes, conn_state, history.",
          table=[["conn_state", "Mənası", "SOC baxımı"], ["S0", "SYN göndərilib, cavab yoxdur", "Scan, bağlı/filtrli host"], ["REJ", "SYN → RST", "Port bağlıdır — scan"], ["SF", "Normal qurulub və bağlanıb", "Uğurlu əlaqə"],
                 ["S1", "Qurulub, bağlanmayıb (hələ açıq)", "Uzunmüddətli sessiya"], ["RSTO / RSTR", "Orijinator / cavab verən RST ilə kəsib", "Kəsilmiş əlaqə"], ["OTH", "Başlanğıc görünməyib", "Capture ortadan başlayıb"]],
          code="ts            uid                 id.orig_h      id.orig_p id.resp_h      id.resp_p proto service duration orig_bytes resp_bytes conn_state\n"
               "1765746300.1  CZk3Xp2hq1Lb8vXy9   192.168.10.62  51001     203.0.113.90   443       tcp   ssl     0.84     517        1395       SF\n"
               "1765746312.4  C4tNq8rV2mZx1Pw0e   192.168.10.62  50301     192.168.10.21  445       tcp   -       -        0          0          S0"),
        S("Digər loglar",
          "• dns.log — query, qtype_name, rcode_name, answers, TTLs.\n• http.log — method, host, uri, user_agent, status_code, resp_mime_types, resp_fuids.\n• ssl.log — server_name (SNI), version, cipher, ja3/ja3s (və ya ja4 plugin), validation_status.\n"
          "• files.log — fuid, mime_type, filename, md5/sha1/sha256, total_bytes, tx_hosts/rx_hosts.\n• notice.log — Zeek skriptlərinin xəbərdarlıqları (məs. SSL::Invalid_Server_Cert, Scan::Port_Scan).\n• weird.log — protokol anomaliyaları.",
          code="zeek-cut ts id.orig_h host uri user_agent < http.log | grep -i sync\ncat conn.log | zeek-cut id.orig_h id.resp_h orig_bytes | sort -k3 -n -r | head",
          note="uid pivot: http.log-da şübhəli sorğu tapdınız → onun uid-ini conn.log-da axtarın (müddət, bayt) → resp_fuids ilə files.log-da hash. Bütün hekayə bir identifikatorla birləşir.", kind="soc"),
    ],
    [
        Q("q1", "conn_state S0 nə deməkdir?", ["Normal əlaqə", "SYN göndərilib, cavab gəlməyib", "RST ilə bağlanıb", "UDP"], 1, "Cavabsız cəhd."),
        Q("q2", "Zeek loglarını bir sessiya üzrə birləşdirən sahə?", ["ts", "uid", "proto", "service"], 1, "Unikal əlaqə ID-si."),
        Q("q3", "Fayl hash-i hansı Zeek logundadır?", ["conn.log", "files.log", "dns.log", "weird.log"], 1, "md5/sha1/sha256."),
    ],
)

SURICATA = L(
    "suricata", "Suricata alertləri (eve.json)",
    "Suricata imza əsaslı IDS/IPS-dir. eve.json-da hər alert: timestamp, flow_id, src_ip/dest_ip/port, proto, alert.signature, alert.signature_id, alert.category, alert.severity (1 — ən yüksək), app_proto və protokol detalları (http, tls, dns). flow_id ilə eyni sessiyanın digər hadisələri (flow, http, fileinfo) tapılır.",
    [
        S("Alertin oxunması",
          "eve.json bir sətir — bir JSON hadisə. jq ilə süzmək rahatdır: jq 'select(.event_type==\"alert\") | [.timestamp,.src_ip,.dest_ip,.alert.signature] | @tsv' eve.json.",
          code="{\"timestamp\":\"2026-12-14T21:05:00.412Z\",\"flow_id\":881245117,\"event_type\":\"alert\",\"src_ip\":\"192.168.10.62\",\"src_port\":51001,\"dest_ip\":\"203.0.113.90\",\"dest_port\":443,\"proto\":\"TCP\",\n"
               " \"alert\":{\"action\":\"allowed\",\"signature_id\":9000301,\"signature\":\"LAB TLS JA3 hash associated with commodity C2 framework\",\"category\":\"A Network Trojan was detected\",\"severity\":1},\n"
               " \"tls\":{\"sni\":\"cdn-sync.example\",\"version\":\"TLS 1.2\",\"ja3\":{\"hash\":\"72a589da586844d7f0818ce684948eea\"}}}",
          table=[["Sahə", "Nə üçün?"], ["alert.signature / signature_id", "Qayda nə axtarır? Qaydanın mətninə baxın"], ["alert.severity", "1 = yüksək, 3 = aşağı"], ["alert.action", "allowed (IDS) / blocked (IPS)"],
                 ["flow_id", "Eyni sessiyanın digər hadisələri"], ["app_proto, tls.sni, http.hostname", "Kontekst"]]),
        S("Kateqoriyalar və prioritet",
          "Alertləri ciddiliyə görə sıralamaq kifayət deyil — aktivin dəyəri (DC, maliyyə serveri) və istiqamət (daxildən xaricə uğurlu əlaqə > xaricdən bloklanmış scan) prioriteti dəyişir. ET (Emerging Threats) qayda adlarında prefiks məna daşıyır: ET MALWARE, ET TROJAN — yüksək; ET POLICY, ET INFO — siyasət/məlumat, çox vaxt aşağı; ET SCAN — kəşfiyyat.",
          note="\"action\":\"allowed\" — IDS rejimində hər şey allowed-dir; bu, hücumun uğurlu olduğunu göstərmir, sadəcə bloklanmadığını göstərir.", kind="tip"),
    ],
    [
        Q("q1", "Suricata-da severity 1 nə deməkdir?", ["Ən aşağı", "Ən yüksək", "Orta", "Informational"], 1, "1 — high."),
        Q("q2", "ET POLICY ilə ET MALWARE alertlərinin fərqi?", ["Fərq yoxdur", "POLICY — siyasət pozuntusu/məlumat; MALWARE — zərərli fəaliyyət imzası", "POLICY daha təhlükəlidir", "MALWARE yalnız e-poçt"], 1, "Prefiks kateqoriyadır."),
        Q("q3", "Alertlə əlaqəli digər eve.json hadisələrini necə tapırsınız?", ["timestamp", "flow_id", "severity", "proto"], 1, "Eyni axın."),
    ],
)

TI = L(
    "threat-intel", "Threat Intelligence, IOC və Pain Pyramid",
    "IOC (indicator of compromise) — kompromis əlaməti: hash, IP, domen, URL, user-agent, JA3, fayl adı, mutex. TI — bu göstəricilərin kontekstlə (kim, hansı kampaniya, nə vaxt, etibarlılıq) mənbəyi. Pyramid of Pain: hash/IP/domeni dəyişmək hücumçu üçün asandır, davranışı (TTP) dəyişmək çətindir.",
    [
        S("Pain Pyramid",
          "David Bianco-nun Pyramid of Pain modeli göstərir: aşağı səviyyəli IOC-ları bloklamaq asandır, amma hücumçunu az narahat edir; davranışa (TTP) əsaslanan aşkarlama ən dayanıqlısıdır.",
          table=[["Səviyyə (aşağıdan)", "Nümunə", "Hücumçu üçün dəyişmək"], ["Hash", "SHA-256 4be1c0…", "Trivial"], ["IP", "203.0.113.90", "Asan"], ["Domen", "cdn-sync.example", "Sadə"],
                 ["Şəbəkə/host artefaktları", "URI /api/v2/sync, UA SyncAgent, JA3", "Bir az çətin"], ["Alətlər", "rclone, Cobalt Strike", "Çətin"], ["TTP", "MFA fatigue → VPN → RDP → exfil", "Ən çətin"]],
          code="IOC zənginləşdirmə suallarına nümunə:\n- Domen nə vaxt qeydiyyatdan keçib? (WHOIS yaşı)\n- IP kimindir? (ASN: bulud, VPS, CDN?)\n- TI-də hansı kontekst var? (kampaniya, ilk/son görünmə, etibarlılıq)\n- Daxili telemetriyada bu IOC-u başqa kim görüb?"),
        S("TI-dən düzgün istifadə",
          "• Paylaşılan infrastruktur: CDN/bulud IP-ləri minlərlə legitim saytı daşıyır — IP-ni bloklamaq biznesi kəsə bilər.\n• IOC yaşlanır: 6 ay əvvəlki C2 IP-si indi başqasınındır.\n• TLP (Traffic Light Protocol): TLP:RED/AMBER/GREEN/CLEAR — paylaşma qaydaları.\n"
          "• Real IOC-ları ictimai alətlərə yükləyərkən ehtiyat: daxili domen adları və ya faylın özü sızma ola bilər — hash axtarışı daha təhlükəsizdir.\n• Format: STIX/TAXII, MISP; daxili TIP (threat intelligence platform).",
          note="Hesabatda IOC-ları \"defang\" edin: hxxp://cdn-sync[.]example, 203.0.113[.]90 — təsadüfən kliklənməsin.", kind="soc"),
    ],
    [
        Q("q1", "Pain Pyramid-in ən yuxarısında nə var?", ["Hash", "IP", "TTP (davranış)", "Domen"], 2, "Davranışı dəyişmək ən çətindir."),
        Q("q2", "Böyük CDN IP-sini TI-də \"zərərli\" görəndə dərhal bloklamaq niyə risklidir?", ["Risk yoxdur", "Paylaşılan infrastrukturdur — legitim saytlar da bloklanar", "CDN-lər şifrəlidir", "IP-lər dəyişmir"], 1, "Kontekst lazımdır."),
        Q("q3", "hxxp://cdn-sync[.]example yazılışı nə üçündür?", ["Səhv", "Defang — linkin təsadüfən açılmaması üçün", "Şifrələmə", "DNS"], 1, "Təhlükəsiz paylaşım."),
    ],
)

TRIAGE = L(
    "triage", "Alert triage, verdiktlər və false positive",
    "Triage — alerti qısa müddətdə qiymətləndirmək: real təhlükədirmi, nə qədər ciddidir, nə etmək lazımdır? Verdiktlər: True Positive (zərərli, eskalasiya), Benign True Positive (qayda düzgün işləyib, amma fəaliyyət icazəlidir — məs. zəiflik skaneri), False Positive (qayda səhv işə düşüb).",
    [
        S("Triage addımları",
          "1) Alert nə deyir? Qaydanı oxu. 2) Kontekst: mənbə/təyinat kimdir (asset, sahibi, rolu), istiqamət, vaxt. 3) Sübut: PCAP/Zeek-də qaydanın axtardığı şey həqiqətən varmı? 4) Korrelyasiya: eyni host-da başqa alert, EDR, proxy, DNS? 5) TI: IOC məlumdur? 6) Verdikt + əsaslandırma. 7) Hərəkət: bağla / tuning / eskalasiya. 8) Sənədləşdir.",
          table=[["Verdikt", "Nümunə", "Hərəkət"], ["True Positive", "Beacon + bilinən C2 JA3 + yeni domen", "Eskalasiya, izolə"], ["Benign True Positive", "ET SCAN Nessus — icazəli skaner 10.99.0.70-dən, plan üzrə", "Bağla; dar suppress"],
                 ["False Positive", "\"SQL injection\" imzası — URL-də legitim \"select\" sözü", "Bağla; qaydanı tuning et"], ["Kifayət qədər məlumat yoxdur", "Yalnız alert, PCAP/log yoxdur", "Əlavə data topla, açıq saxla"]]),
        S("Tuning, beacon və JA3/JA4",
          "Tuning: qaydanı söndürmək son çarədir — əvəzinə threshold (eyni mənbədən N alert/dəq), suppress (konkret host + konkret sid), qaydanın özünü dəqiqləşdirmək. Hər tuning sənədləşdirilir və vaxtaşırı yenidən baxılır.\n"
          "Beacon aşkarlaması (statistik): eyni src→dst üçün intervalların orta qiyməti və sapması (aşağı sapma = müntəzəm), oxşar bayt ölçüləri, uzun müddət. RITA (Real Intelligence Threat Analytics) Zeek logları üzərində bunu edir.\n"
          "JA3/JA4 — TLS Client Hello-nun barmaq izi: eyni zərərli proqram eyni JA3 yaradır, domen/IP dəyişsə belə. Amma populyar kitabxanalar (Python requests, Go) da eyni JA3-ü paylaşır — tək başına hökm deyil.",
          note="SOC metrikası: alertlərin çoxu false positive-dirsə, analitiklər \"alert yorğunluğu\"na düşür və real alerti buraxırlar. Tuning — aşkarlamanın keyfiyyətinin bir hissəsidir.", kind="soc"),
    ],
    [
        Q("q1", "İcazəli zəiflik skanerindən ET SCAN alerti — verdikt?", ["True Positive — eskalasiya", "Benign True Positive", "False Positive", "Məlumat azdır"], 1, "Qayda düzgündür, fəaliyyət icazəlidir."),
        Q("q2", "Qayda \"SQL injection\" deyir, PCAP-da isə URL /reports?sort=select_date. Verdikt?", ["True Positive", "False Positive — imza legitim sözə uyğun gəlib", "Benign TP", "Eskalasiya"], 1, "Sübut yoxlanıldı."),
        Q("q3", "Səs-küylü qayda üçün ən yaxşı ilk addım?", ["Qaydanı silmək", "Dar suppress/threshold və ya qaydanı dəqiqləşdirmək, sənədləşdirmək", "SIEM-i söndürmək", "Alertləri oxumamaq"], 1, "Görünürlüyü itirmədən səs-küyü azaltmaq."),
        Q("q4", "JA3 uyğunluğu tək başına niyə kifayət deyil?", ["JA3 şifrəlidir", "Fərqli proqramlar eyni TLS kitabxanasından istifadə edib eyni JA3 yarada bilər", "JA3 yalnız HTTP-dir", "JA3 dəyişmir"], 1, "Kontekstlə birlikdə."),
    ],
)

ATTACK = L(
    "use-cases", "Aşkarlama use-case-ləri və MITRE ATT&CK",
    "Use-case — \"nəyi, hansı datada, hansı məntiqlə aşkarlayırıq?\" sualının sənədləşdirilmiş cavabıdır. MITRE ATT&CK hücum texnikalarını kataloqlaşdırır; şəbəkə monitorinqi xüsusən Discovery, Lateral Movement, Command and Control və Exfiltration taktikalarını görür.",
    [
        S("Şəbəkə datası ilə görünən texnikalar",
          "Hər use-case üçün: məqsəd, ATT&CK ID, data mənbəyi, məntiq (qayda/sorğu), gözlənilən false positive-lər, triage addımları. Bu, yeni analitikin alertə necə yanaşacağını müəyyən edir.",
          table=[["Taktika", "Texnika (ID)", "Şəbəkə siqnalı", "Mənbə"], ["Discovery", "Network Service Discovery (T1046)", "Çox host/port, S0/REJ", "Zeek conn, firewall"],
                 ["Lateral Movement", "SMB/Windows Admin Shares (T1021.002)", "ADMIN$/C$-a exe yazma", "Zeek smb_files, Suricata"], ["Lateral Movement", "Remote Desktop (T1021.001)", "İş stansiyaları arası 3389", "conn.log, firewall"],
                 ["C2", "Application Layer Protocol: Web (T1071.001)", "Müntəzəm HTTP/TLS beacon", "conn, ssl, http, RITA"], ["C2", "DNS (T1071.004)", "Uzun subdomain, TXT, yüksək həcm", "dns.log"],
                 ["Exfiltration", "Exfiltration Over Web Service (T1567)", "Bulud paylaşımına böyük upload", "Proxy, conn orig_bytes"], ["Credential Access", "Adversary-in-the-Middle (T1557)", "Rogue RA/DHCPv6, ARP anomaliyası", "Zeek, switch logları"]]),
        S("Use-case nümunəsi",
          "Aşağıda Modul 14 və bu moduldakı lateral movement üçün yazılmış use-case kartı var.",
          code="Ad:        Daxili host-dan maliyyə serverlərinin ADMIN$ paylaşımına icra faylı yazılması\nATT&CK:    T1021.002, T1570 (Lateral Tool Transfer)\nData:      Zeek smb_files.log, Suricata\n"
               "Məntiq:    action=SMB::FILE_WRITE AND path=~\"ADMIN\\$|C\\$\" AND name=~\"\\.(exe|dll|ps1|bat)$\"\nFP:        Proqram təminatı paylama serveri (SCCM 10.99.0.15)\nTriage:    mənbə host-un istifadəçisi, istifadə olunan hesab, faylın hash-i, hədəfdə yaradılan xidmət (EDR 7045)",
          note="Bu platformanın modul 14-dəki ransomware və bu moduldakı alert növbəsi eyni use-case-lərə əsaslanır — hər SOC scenarisini ATT&CK ID-ləri ilə qeyd etməyi vərdiş edin.", kind="soc"),
    ],
    [
        Q("q1", "Müntəzəm TLS beacon hansı ATT&CK taktikasına aiddir?", ["Discovery", "Command and Control", "Exfiltration", "Initial Access"], 1, "T1071.001."),
        Q("q2", "Use-case sənədində \"gözlənilən false positive-lər\" niyə yazılır?", ["Formallıq", "Triage-i sürətləndirmək və icazəli fəaliyyəti əvvəlcədən tanımaq üçün", "Lazım deyil", "Hüquqi tələb"], 1, "Analitik nəyi istisna edəcəyini bilir."),
        Q("q3", "Hansı Zeek logu ADMIN$-a fayl yazılmasını göstərir?", ["dns.log", "smb_files.log", "ssl.log", "weird.log"], 1, "SMB fayl əməliyyatları."),
    ],
)

LESSONS = (NSM, ZEEK, SURICATA, TI, TRIAGE, ATTACK)

FAQ = (
    ("Zeek və Suricata-dan hansı daha yaxşıdır?", "Fərqli işləri görürlər: Suricata məlum imzalara görə alert verir, Zeek hər şeyi detallı loglayır (ov və araşdırma üçün). Security Onion ikisini birlikdə işlədir."),
    ("Şifrəli trafikdə NSM işləyirmi?", "Məzmun görünmür, amma conn.log (bayt, müddət, interval), ssl.log (SNI, JA3/JA4, sertifikat), DNS və statistika beacon, exfil və anomal davranışı göstərir."),
    ("Bir alertə nə qədər vaxt ayırmalıyam?", "Triage adətən 5–15 dəqiqə: verdikt və ya eskalasiya. Dərin araşdırma ayrıca insident kimi açılır. Vaxt limitini keçirsinizsə — kömək istəyin və ya eskalasiya edin."),
    ("Benign True Positive və False Positive fərqi niyə vacibdir?", "FP — qayda səhvdir (tuning qaydaya). BTP — qayda düzgündür, kontekst icazəlidir (istisna fəaliyyətə/host-a). Metrikalar və tuning qərarları fərqli olur."),
    ("IOC-u bloklamaq kifayətdirmi?", "Xeyr. Blok — simptom; həmçinin infeksiyalı host-lar, giriş vektoru və davranış (TTP) üçün aşkarlama qurulmalıdır, yoxsa hücumçu yeni IP/domenlə qayıdır."),
    ("Real zərərli PCAP-larla məşq edə bilərəmmi?", "Yalnız təhsil üçün paylaşılan PCAP-larla, izolə edilmiş analiz VM-ində, faylları icra etmədən. Bu platforma sintetik datadan istifadə edir."),
    ("Ən çox edilən səhvlər hansılardır?", "Alerti PCAP/log yoxlamadan bağlamaq; yalnız severity-yə baxmaq; IDS \"allowed\"-ı uğurlu hücum saymaq; CDN IP-lərini bloklamaq; qaydaları söndürmək; verdikti əsaslandırmamaq; IOC-ları defang etmədən paylaşmaq."),
)

CAPTURE = (
    P(1, "0.000", "192.168.10.62", "192.168.10.53", "DNS", 80, "Standard query 0x11c4 A cdn-sync.example",
      ("UDP", ("Source port: 53201", "Destination port: 53")), ("DNS", ("Query: cdn-sync.example type A",))),
    P(2, "0.019", "192.168.10.53", "192.168.10.62", "DNS", 96, "Standard query response 0x11c4 A cdn-sync.example A 203.0.113.90",
      ("UDP", ("Source port: 53", "Destination port: 53201")), ("DNS", ("Query: cdn-sync.example type A", "Answer: cdn-sync.example A 203.0.113.90 (TTL 60)"))),
    P(3, "0.030", "192.168.10.62", "203.0.113.90", "TLS", 517, "Client Hello (SNI=cdn-sync.example)",
      ("TCP", ("Source port: 51001", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 0")),
      ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: cdn-sync.example", "JA3: 72a589da586844d7f0818ce684948eea", "JA3 full: 771,49192-49191-49172-49171-159-158-57-51-157-156-61-60-53-47-10,0-10-11-13-35-23-65281,29-23-24,0"))),
    P(4, "0.091", "203.0.113.90", "192.168.10.62", "TLS", 1395, "Server Hello, Certificate",
      ("TCP", ("Source port: 443", "Destination port: 51001", "Flags: 0x018 (PSH, ACK)", "Stream index: 0")),
      ("TLS", ("Handshake Type: Server Hello (2)", "Certificate: CN=cdn-sync.example, issuer CN=cdn-sync.example (self-signed)", "Validity: 2026-12-11 → 2027-12-11"))),
    P(5, "300.031", "192.168.10.62", "203.0.113.90", "TLS", 517, "Client Hello (SNI=cdn-sync.example)",
      ("TCP", ("Source port: 51007", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 1")),
      ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: cdn-sync.example", "JA3: 72a589da586844d7f0818ce684948eea"))),
    P(6, "600.029", "192.168.10.62", "203.0.113.90", "TLS", 517, "Client Hello (SNI=cdn-sync.example)",
      ("TCP", ("Source port: 51013", "Destination port: 443", "Flags: 0x018 (PSH, ACK)", "Stream index: 2")),
      ("TLS", ("Handshake Type: Client Hello (1)", "Server Name: cdn-sync.example", "JA3: 72a589da586844d7f0818ce684948eea"))),
    P(7, "610.400", "10.99.0.70", "192.168.20.80", "TCP", 66, "41822 → 443 [SYN] (Nessus scan)",
      ("TCP", ("Source port: 41822", "Destination port: 443", "Flags: 0x002 (SYN)"))),
    P(8, "612.100", "192.168.10.40", "198.51.100.80", "HTTP", 410, "GET /reports?sort=select_date&filter=union_dept HTTP/1.1",
      ("TCP", ("Source port: 50544", "Destination port: 80", "Flags: 0x018 (PSH, ACK)")),
      ("HTTP", ("Request Method: GET", "Request URI: /reports?sort=select_date&filter=union_dept", "Host: reports.partner.example", "User-Agent: Mozilla/5.0 (Windows NT 10.0) Edge/131.0"))),
)

LAB = (
    T("z1", "evidence", "Bu conn.log sətirlərində hansı conn_state scan-a işarədir?", "S0 və REJ — cavabsız SYN və RST; eyni mənbədən çox host-a 445 — horizontal scan.",
      options=("SF", "S0 və REJ (bir mənbədən çox host-a 445)", "S1", "OTH"), correct=1,
      evidence="id.orig_h      id.resp_h      id.resp_p conn_state\n192.168.10.62  192.168.10.20  445       S0\n192.168.10.62  192.168.10.21  445       REJ\n192.168.10.62  192.168.10.22  445       S0\n192.168.10.62  192.168.10.23  445       S0\n192.168.10.40  198.51.100.80  443       SF"),
    T("z2", "evidence", "conn.log: hansı uid ən çox orig_bytes (çıxış) göndərib?", "CbX91uQ4kfm2s — 1 873 400 112 bayt, 6127 s (≈1 saat 42 dəq).", accept=("cbx91uq4kfm2s",),
      evidence="uid             id.orig_h      id.resp_h       duration  orig_bytes   resp_bytes\nCZk3Xp2hq1Lb8   192.168.10.62  203.0.113.90    0.84      517          1395\nCbX91uQ4kfm2s   192.168.10.57  198.51.100.240  6127.1    1873400112   5120\nCa1Lm0Qp9zT7w   192.168.10.40  198.51.100.80   4.2       12011        310442"),
    T("z3", "evidence", "Zeek http.log və files.log: şübhəli sorğunun uid-i ilə hansı fayl hash-i (sha256-nın ilk 8 simvolu) bağlıdır?", "http.log-da uid CHta7Yp2 → resp_fuids FqK2b9 → files.log sha256 4be1c0d2… (Invoice_2026_12.hta).",
      accept=("4be1c0d2",),
      evidence="http.log:\nuid       id.orig_h      host                          uri                          resp_mime_types   resp_fuids\nCHta7Yp2  192.168.10.31  invoice-docs-review.example   /docs/Invoice_2026_12.hta    application/hta   FqK2b9\n"
               "CNorm441  192.168.10.40  www.example.com               /news                        text/html         Fx00a1\n\nfiles.log:\nfuid    mime_type        filename              sha256\nFx00a1  text/html        -                     9a1c…\nFqK2b9  application/hta  Invoice_2026_12.hta   4be1c0d2a9e7f3b6a8c5d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1"),
    T("z4", "evidence", "ssl.log: hansı sertifikat əlaməti şübhəlidir?", "validation_status: self signed certificate, sertifikat 3 gün əvvəl yaradılıb, domen \"cdn\" adını təqlid edir.",
      options=("TLS 1.3 istifadəsi", "Self-signed sertifikat, 3 günlük, CDN-ə oxşar ad", "Port 443", "SNI-nin olması"), correct=1,
      evidence="ts           id.orig_h      server_name        version  ja3                               validation_status             cert_not_before\n2026-12-14   192.168.10.62  cdn-sync.example   TLSv12   72a589da586844d7f0818ce684948eea  self signed certificate       2026-12-11\n2026-12-14   192.168.10.40  www.example.com    TLSv13   773906b0efdefa24a7f2b8eb6985bf37  ok                            2026-09-01"),
    T("z5", "capture", "Capture: cdn-sync.example-ə Client Hello-lar arasında interval neçə saniyədir?", "0.03 → 300.03 → 600.03 — 300 s (5 dəqiqə); eyni JA3, eyni ölçü (517).", accept=("300", "300 s", "5 dəqiqə"), hint='Filtr: tls.handshake.extensions_server_name == "cdn-sync.example"'),
    T("z6", "capture", "Paket 3: Client Hello-nun JA3 hash-i?", "72a589da586844d7f0818ce684948eea — TI-də commodity C2 framework ilə əlaqələndirilir (sintetik).", accept=("72a589da586844d7f0818ce684948eea",), hint="Filtr: tls"),
    T("z7", "capture", "Paket 4: server sertifikatının əsas problemi?", "issuer = subject (self-signed), 2026-12-11-də yaradılıb — real CDN-lər ictimai CA sertifikatı istifadə edir.",
      options=("Müddəti bitib", "Self-signed və təzə yaradılıb", "Wildcard-dır", "Sertifikat yoxdur"), correct=1, hint="Filtr: tls"),
    T("z8", "evidence", "Bu Suricata alertinin severity-si və istiqaməti hansı prioritet verir?", "Severity 1, daxildən xaricə, allowed, müntəzəm təkrarlanır — yüksək prioritet.",
      options=("Aşağı — informational", "Yüksək — severity 1, daxili host-dan xaricə uğurlu (allowed) TLS, təkrarlanır", "Orta — scan", "Heç biri"), correct=1,
      evidence="{\"timestamp\":\"2026-12-14T21:05:00.412Z\",\"flow_id\":881245117,\"event_type\":\"alert\",\"src_ip\":\"192.168.10.62\",\"dest_ip\":\"203.0.113.90\",\"dest_port\":443,\n \"alert\":{\"action\":\"allowed\",\"signature_id\":9000301,\"signature\":\"LAB TLS JA3 hash associated with commodity C2 framework\",\"severity\":1},\"tls\":{\"sni\":\"cdn-sync.example\"}}\n(eyni alert 21:10, 21:15, 21:20 — 4 dəfə)"),
    T("z9", "capture", "Paket 7: 10.99.0.70-dən gələn SYN üçün ET SCAN alerti var. Kontekst: 10.99.0.70 — icazəli Nessus skaneri, plan üzrə. Verdikt?", "Benign True Positive — qayda düzgün işləyib, fəaliyyət icazəlidir; dar suppress (src 10.99.0.70 + scan sid-ləri) və sənədləşdirmə.",
      options=("True Positive — eskalasiya", "Benign True Positive", "False Positive", "Məlumat yoxdur"), correct=1, hint="Filtr: ip.src == 10.99.0.70"),
    T("z10", "capture", "Paket 8 üçün \"ET WEB_SERVER Possible SQL Injection SELECT/UNION\" alerti var. Verdikt?", "False Positive — URI-də select_date və union_dept parametr dəyərləridir, SQL sintaksisi yoxdur; partner hesabat saytına adi brauzer sorğusu.",
      options=("True Positive — SQLi hücumu", "False Positive — legitim parametr adları imzaya uyğun gəlib", "Benign TP", "Eskalasiya"), correct=1, hint="Filtr: http.request"),
    T("z11", "evidence", "Pyramid of Pain-ə görə bu IOC-lardan hansı hücumçu üçün dəyişməsi ən çətin olanıdır?", "Davranış/TTP: 5 dəqiqəlik TLS beacon + self-signed sertifikat + yeni domen şablonu. Hash/IP/domen asan dəyişir.",
      options=("203.0.113.90", "cdn-sync.example", "Faylın SHA-256-ı", "Davranış: müntəzəm TLS beacon + təzə self-signed sertifikat + yeni domen"), correct=3),
    T("z12", "evidence", "Bu IOC-un defang olunmuş düzgün yazılışı hansıdır?", "hxxps://cdn-sync[.]example və 203.0.113[.]90.",
      options=("https://cdn-sync.example", "hxxps://cdn-sync[.]example", "cdn-sync.example:443", "CDN-SYNC.EXAMPLE"), correct=1),
    T("z13", "evidence", "RITA beacon analizinə görə hansı əlaqə ən çox beacon-a bənzəyir?", "192.168.10.62 → 203.0.113.90: score 0.97, interval sapması 0.4 s, eyni ölçü, 288 əlaqə/gün (5 dəq).", accept=("203.0.113.90", "192.168.10.62 -> 203.0.113.90", "192.168.10.62 → 203.0.113.90"),
      evidence="Score  Source          Destination      Connections  Avg Bytes  Interval  Interval stddev\n0.97   192.168.10.62   203.0.113.90     288          1912       300 s     0.4 s\n0.71   192.168.10.15   198.51.100.30    96           842        900 s     41 s   (antivirus yeniləmə serveri)\n0.33   192.168.10.40   198.51.100.80    61           48210      —         —"),
    T("z14", "evidence", "0.71 skorlu əlaqə (antivirus yeniləmə serveri) ilə nə etmək lazımdır?", "Kontekstlə yoxlanılıb benign kimi qeyd olunur — legitim proqramlar da müntəzəm \"beacon\" edir; allowlist-ə sənədləşdirmə ilə.",
      options=("Dərhal bloklamaq", "Kontekstlə təsdiqləyib benign kimi sənədləşdirmək və allowlist-ə əlavə etmək", "Eskalasiya", "Host-u izolə etmək"), correct=1),
    T("z15", "evidence", "Bu alert üçün ən uyğun tuning hansıdır?", "Dar suppress: yalnız sid 2010937 + src 10.99.0.70 (icazəli skaner); qayda digər mənbələr üçün aktiv qalır.",
      options=("Qaydanı (sid 2010937) tam söndürmək", "suppress gen_id 1, sig_id 2010937, track by_src, ip 10.99.0.70", "Bütün ET SCAN qaydalarını söndürmək", "Suricata-nı söndürmək"), correct=1,
      evidence="ET SCAN Suspicious inbound to mySQL port 3306 (sid 2010937) — son 7 gündə 4 812 alert, hamısı src 10.99.0.70 (Nessus, həftəlik plan)"),
)

SOC = Soc(
    "Səhər alert növbəsi: hansı real təhlükədir?",
    "Gecə növbəsindən 5 alert qalıb. Hər birini qiymətləndirin, real təhlükəni tapın və onun üçün addımları müəyyənləşdirin. Bütün data sintetikdir.",
    (
        ("Alert növbəsi (Suricata, sintetik)",
         "A  21:05Z  sev 1  LAB TLS JA3 hash associated with commodity C2 framework   192.168.10.62 → 203.0.113.90:443  (×4)\n"
         "B  21:40Z  sev 2  ET SCAN Nessus User Agent                                 10.99.0.70 → 192.168.20.0/24\n"
         "C  22:02Z  sev 2  ET WEB_SERVER Possible SQL Injection SELECT/UNION         192.168.10.40 → 198.51.100.80:80\n"
         "D  22:15Z  sev 3  ET POLICY Dropbox.com Offsite File Backup in Use          192.168.10.33 → 162.125.x.x:443\n"
         "E  21:20Z  sev 2  ET POLICY SMB2 NT Create AndX Request For an Executable   192.168.10.62 → 192.168.10.20:445"),
        ("Zeek və kontekst (sintetik)",
         "conn.log: 192.168.10.62 → 203.0.113.90:443 hər 300 s, 1.9 KB, 21:00Z-dən bəri; ssl.log: cdn-sync.example, self-signed, cert 2026-12-11.\n"
         "conn.log: 192.168.10.62 → 192.168.10.20:445 SF, 21:20Z; smb_files.log: \\\\192.168.10.20\\ADMIN$\\svc_upd.exe (WRITE), sha256 9e0a…\n"
         "Asset DB: 192.168.10.62 = PC-FIN-14 (a.nasirova); 192.168.10.20 = FS-FIN-01 (maliyyə fayl serveri); 10.99.0.70 = Nessus (həftəlik bazar ertəsi skanı — bu gün bazar ertəsidir);\n"
         "192.168.10.33 = PC-MKT-02 — marketinq şöbəsində Dropbox istifadəsinə rəsmi icazə var (siyasət IT-2025-14).\n"
         "C: URI /reports?sort=select_date&filter=union_dept — partner hesabat portalı."),
        ("TI (sintetik)",
         "cdn-sync.example: qeydiyyat 4 gün əvvəl, privacy-protected WHOIS; 203.0.113.90: VPS hosting ASN; JA3 72a589da…: TI-də C2 framework ilə əlaqə (orta etibarlılıq)."),
    ),
    (
        T("q1", "evidence", "Hansı alert(lər) True Positive-dir və eskalasiya tələb edir?", "A və E — eyni host (PC-FIN-14): C2 beacon və ADMIN$ paylaşımına exe yazılması (lateral movement).",
          options=("Yalnız B", "A və E — eyni host-dan C2 beacon və ADMIN$-a icra faylı", "C və D", "Hamısı"), correct=1),
        T("q2", "evidence", "B, C və D alertlərinin verdiktləri?", "B — Benign TP (plan üzrə Nessus); C — FP (parametr adları); D — Benign TP (icazəli Dropbox, siyasət IT-2025-14).",
          options=("Hamısı TP", "B: Benign TP, C: False Positive, D: Benign TP", "B: FP, C: TP, D: FP", "Hamısı FP"), correct=1),
        T("q3", "evidence", "Hücumçu yayılmaq üçün hansı server-ə fayl yazıb? (host adı)", "FS-FIN-01 (192.168.10.20) — \\\\ADMIN$\\svc_upd.exe; PsExec-ə bənzər xidmət yaradılması ehtimalı.", accept=("fs-fin-01", "192.168.10.20")),
        T("q4", "evidence", "Bloklama və ov üçün IOC dəsti?", "cdn-sync.example, 203.0.113.90, JA3 72a589da…, svc_upd.exe sha256 9e0a…, davranış: 300 s TLS beacon + ADMIN$ yazma.",
          options=("Yalnız 203.0.113.90", "cdn-sync[.]example, 203.0.113[.]90, JA3 72a589da…, svc_upd.exe sha256 və davranış (5 dəq TLS beacon, ADMIN$ exe yazma)", "Dropbox IP-ləri", "10.99.0.70"), correct=1),
        T("q5", "evidence", "Dərhal addımlar?", "PC-FIN-14 və FS-FIN-01-i izolə et, domen/IP-ni blokla, svc_upd.exe və xidmətləri EDR ilə topla, a.nasirova hesabını blokla və istifadə olunan admin hesabını tap, IOC üzrə bütün mühitdə ov, IR-ə eskalasiya; B/D üçün sənədləşdirilmiş suppress, C üçün qayda tuning.",
          options=("Bütün alertləri bağlamaq",
                   "PC-FIN-14 və FS-FIN-01-i izolə etmək, cdn-sync.example/203.0.113.90-ı bloklamaq, svc_upd.exe və yaradılan xidməti EDR ilə toplamaq (icra etmədən), ADMIN$-a yazmaq üçün istifadə olunan hesabı müəyyənləşdirib bloklamaq, IOC və davranış üzrə bütün host-larda ov, IR-ə eskalasiya; B və D üçün sənədləşdirilmiş dar suppress, C üçün qaydanın dəqiqləşdirilməsi",
                   "Suricata-nı yenidən başlatmaq", "Yalnız Dropbox-u bloklamaq"), correct=1),
    ),
    "Hər alert üçün verdikt və əsaslandırma, real hadisənin hekayəsi, IOC-lar və addımlar.",
    "A (TP): PC-FIN-14 (192.168.10.62, a.nasirova) 21:00Z-dən hər 300 s cdn-sync.example (203.0.113.90, 4 günlük domen, VPS, self-signed sertifikat) ilə TLS əlaqəsi qurur; JA3 C2 framework ilə əlaqəlidir — aktiv C2 beacon. "
    "E (TP): 21:20Z eyni host FS-FIN-01-in ADMIN$ paylaşımına svc_upd.exe yazıb — lateral movement (PsExec-ə bənzər). B (Benign TP): icazəli Nessus, bazar ertəsi planı. C (FP): select_date/union_dept parametr adlarıdır, SQL sintaksisi yoxdur. D (Benign TP): marketinq üçün icazəli Dropbox.\n"
    "Addımlar: PC-FIN-14 və FS-FIN-01-i izolə etmək; domen və IP-ni bloklamaq; svc_upd.exe, xidmət və persistence-i EDR ilə toplamaq; ADMIN$ üçün istifadə edilən hesabı (admin hüquqlu) tapmaq və bloklamaq/parolu sıfırlamaq; JA3, domen, hash və beacon davranışı üzrə ov; IR-ə eskalasiya. "
    "Tuning: B üçün src 10.99.0.70 + scan sid-ləri suppress, D üçün PC-MKT qrupu üzrə istisna (siyasət istinadı ilə), C üçün qaydanı SQL sintaksisi (UNION SELECT, ' OR 1=1) tələb edəcək şəkildə dəqiqləşdirmək.",
    ("A + E = TP: C2 beacon və ADMIN$ lateral movement", "B, D — Benign TP; C — FP", "IOC: cdn-sync.example, 203.0.113.90, JA3, svc_upd.exe", "İzolə, hesab, ov, eskalasiya", "Dar suppress və tuning sənədləşdirilir"),
)

MODULE = TrackModule(
    key="net-monitoring", num=22, category="soc", title="Network Monitoring & Detection", title_az="Şəbəkə monitorinqi və aşkarlama", icon="📡",
    summary="NSM arxitekturası və data növləri, Security Onion, Zeek logları (conn, dns, http, ssl, files) və uid pivot, conn_state, Suricata eve.json alertləri, TI, IOC və Pyramid of Pain, "
            "alert triage və verdiktlər (TP, Benign TP, FP), tuning, beacon aşkarlaması və JA3/JA4 — real alert növbəsi ilə.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE, cli="",
    real_tools=(("Zeek", "zeek-cut id.orig_h id.resp_h conn_state < conn.log", "Əlaqə xülasəsi"), ("Suricata", "jq 'select(.event_type==\"alert\")' eve.json", "Alertlər"),
                ("Security Onion", "Alerts → Hunt → PCAP", "NSM platforması"), ("RITA", "rita show-beacons dataset", "Beacon aşkarlaması (Zeek üzərində)"),
                ("Wireshark", "tls.handshake.extensions_server_name", "SNI və JA3 yoxlaması")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)
