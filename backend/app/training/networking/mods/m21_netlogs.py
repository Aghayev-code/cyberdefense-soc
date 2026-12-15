"""Module 21: Network Logs Analysis (new material: log formats and normalisation, firewall logs (Cisco ASA, FortiGate, Palo Alto),
proxy/SWG logs, DNS logs and DGA/NXDOMAIN patterns, DHCP logs and IP-to-host attribution, VPN logs and impossible travel, NetFlow/IPFIX
and beacon/exfil detection, correlation, pivoting, timeline building and SIEM queries (SPL, KQL)). All logs are synthetic;
203.0.113.0/24, 198.51.100.0/24 and 192.0.2.0/24 are documentation ranges and *.example domains are reserved."""
from __future__ import annotations

from app.training.networking.mods._h import L, Q, S, T
from app.training.networking.track import Soc, TrackModule

BASICS = L(
    "log-basics", "Log formatları, normallaşdırma və vaxt",
    "Hər cihaz öz formatında yazır: Syslog mətn, key=value (FortiGate), CSV (Palo Alto), CEF/LEEF (SIEM-ə göndərmək üçün), JSON (bulud, Zeek, Suricata eve.json). SIEM bunları normallaşdırır: src_ip, dest_ip, dest_port, user, action, bytes_out — eyni sahə adları ilə bütün mənbələrdə axtarış.",
    [
        S("Eyni hadisə, fərqli formatlar",
          "Analitikin ilk bacarığı — sətirdə 5 sualın cavabını tapmaq: NƏ VAXT? KİM (mənbə)? HARA (təyinat, port)? NƏ OLDU (action)? NƏ QƏDƏR (bayt, müddət)?",
          code="ASA:   Dec 15 2026 01:14:05: %ASA-4-106023: Deny tcp src inside:192.168.10.31/50301 dst outside:198.51.100.7/4444 by access-group \"IN\"\n"
               "Forti: date=2026-12-15 time=01:14:05 tz=\"+0400\" srcip=192.168.10.31 srcport=50301 dstip=198.51.100.7 dstport=4444 proto=6 action=\"deny\" policyid=12\n"
               "PAN:   2026/12/15 01:14:05,TRAFFIC,end,192.168.10.31,198.51.100.7,...,50301,4444,tcp,deny,...,policy=Block-Outbound\n"
               "CEF:   CEF:0|Vendor|FW|1.0|106023|Deny|5|src=192.168.10.31 spt=50301 dst=198.51.100.7 dpt=4444 proto=TCP act=deny\n"
               "JSON:  {\"ts\":\"2026-12-14T21:14:05Z\",\"src_ip\":\"192.168.10.31\",\"dest_ip\":\"198.51.100.7\",\"dest_port\":4444,\"action\":\"blocked\"}"),
        S("Vaxt — korrelyasiyanın açarı",
          "Bir mənbə UTC, digəri yerli vaxt (AZT, UTC+4), üçüncüsü vaxt zonasız yazırsa, eyni hadisə saatlarla \"sürüşür\". Qayda: SIEM-də hər şeyi UTC-də saxla, mənbənin zonasını parser-də təyin et, hesabatda zonanı həmişə yaz (21:14:05Z = 01:14:05 AZT). Modul 18-dəki NTP məsələsi burada həlledicidir.",
          table=[["Mənbə", "Yazılış", "UTC"], ["FortiGate", "01:14:05 tz=+0400", "21:14:05Z (əvvəlki gün)"], ["JSON (bulud)", "2026-12-14T21:14:05Z", "21:14:05Z"], ["Windows Event", "01:14:05 (yerli, zonasız!)", "Host-un zonası bilinməlidir"]],
          note="Gecə yarısını keçəndə tarix də dəyişir: 15 dekabr 01:14 AZT = 14 dekabr 21:14 UTC. Hesabatlarda bu səhv çox olur.", kind="warn"),
    ],
    [
        Q("q1", "CEF/LEEF formatı nə üçündür?", ["Paket capture", "Müxtəlif cihaz loglarını SIEM-ə vahid strukturda göndərmək", "Şifrələmə", "DHCP"], 1, "Common Event Format."),
        Q("q2", "15.12.2026 02:30 AZT (UTC+4) — UTC-də?", ["15.12 06:30", "14.12 22:30", "15.12 02:30", "14.12 18:30"], 1, "4 saat geri, tarix dəyişir."),
        Q("q3", "Normallaşdırmanın əsas faydası?", ["Loglar kiçilir", "Bütün mənbələrdə eyni sahə adları ilə axtarış və korrelyasiya", "Loglar şifrələnir", "Heç biri"], 1, "src_ip hər yerdə src_ip-dir."),
    ],
)

FW = L(
    "firewall-logs", "Firewall logları",
    "Firewall logu \"kim kimlə danışdı və icazə verildimi\" sualına cavab verir. Deny logları kəşfiyyat və zərərli çıxış cəhdlərini, allow logları isə uğurlu əlaqələri (və həcmi) göstərir. Ən dəyərli sahələr: zaman, src/dst IP və port, NAT, qayda, hərəkət, bayt, müddət, tətbiq (NGFW).",
    [
        S("Nümunələr və şablonlar",
          "Bir sətir az şey deyir; şablon isə çox şey. Logları mənbə üzrə qruplaşdırıb say (stats/summarize) — scan, beacon və exfil sayda görünür.",
          table=[["Şablon", "Nə ola bilər?"], ["Bir mənbə → çox təyinat, eyni port, deny", "Horizontal scan / worm"], ["Bir mənbə → bir təyinat, çox port", "Vertical port scan"],
                 ["Daxildən qeyri-adi porta allow (4444, 1337, 8443, 6667)", "C2 / reverse shell"], ["Müntəzəm intervalla kiçik əlaqələr", "Beaconing"], ["Gecə böyük bytes_out", "Exfiltration"],
                 ["DMZ → daxili yeni əlaqə", "Lateral movement"], ["Çoxlu deny, sonra eyni hədəfə allow", "Qayda dəyişikliyi və ya yol tapılması"]],
          code="index=fw action=deny src_ip=192.168.10.31 earliest=-1h\n| stats dc(dest_ip) AS hosts, values(dest_port) AS ports BY src_ip\n| where hosts > 20"),
        S("Cisco ASA mesajları",
          "%ASA-6-302013 Built TCP connection (allow), %ASA-6-302014 Teardown (bayt və müddət ilə), %ASA-4-106023 Deny by access-group, %ASA-2-106001 Inbound TCP connection denied, %ASA-4-733100 threat detection (scan rate). Teardown mesajında bytes — exfil üçün ən faydalı sahə.",
          note="Allow logu \"təhlükəsiz\" demək deyil: icazə verilmiş 443 əlaqəsi C2 ola bilər. Deny logu isə \"hücum uğursuz oldu\" deməkdir, amma host-un artıq ələ keçdiyini göstərə bilər (zərərli proqram çıxmağa çalışır).", kind="soc"),
    ],
    [
        Q("q1", "Daxili host-dan xarici 4444 portuna çoxlu deny. Ən vacib nəticə?", ["Firewall işləyir, problem yoxdur", "Host-da çıxmağa çalışan zərərli proqram ola bilər — host araşdırılmalıdır", "DNS problemi", "NTP"], 1, "Deny — həm də infeksiya siqnalı."),
        Q("q2", "Exfiltration həcmini ASA-da hansı mesaj göstərir?", ["106023", "302014 Teardown (bytes)", "302013 Built", "733100"], 1, "Teardown bağlanma anında baytları yazır."),
        Q("q3", "Bir mənbədən bir təyinatın 1–1024 portlarına deny. Bu?", ["Horizontal scan", "Vertical port scan", "Beacon", "Exfil"], 1, "Bir host, çox port."),
    ],
)

PROXY = L(
    "proxy-logs", "Proxy/SWG logları",
    "Proxy logu veb fəaliyyətinin ən detallı mənbəyidir: istifadəçi adı (autentifikasiya ilə), tam URL, metod, status, kateqoriya, user-agent, bytes_in/bytes_out, content-type, hərəkət. HTTPS-də TLS inspection yoxdursa, yalnız host (CONNECT) görünür.",
    [
        S("Squid / SWG nümunəsi",
          "Squid access.log: epoch vaxt, müddət (ms), müştəri IP, nəticə/status, bayt, metod, URL, istifadəçi, iyerarxiya/server, content-type. SWG-lərdə (Zscaler, Netskope) key=value və ya JSON.",
          code="1765746845.120  842 192.168.10.31 TCP_MISS/200 7342 GET http://invoice-docs-review.example/docs/Invoice_2026_12.hta l.rzayeva HIER_DIRECT/203.0.113.66 application/hta\n"
               "time=2026-12-15T01:42:10+04:00 user=m.aliyev src=192.168.10.57 method=POST url=https://files-share.example/upload category=\"File Sharing\" action=allow bytes_out=1873400112 bytes_in=5120 ua=\"rclone/v1.68\"",
          table=[["Sahə", "Niyə vacib?"], ["user", "IP deyil, şəxs — DHCP-ə ehtiyac qalmır"], ["category", "Newly registered, Uncategorized, File Sharing, Malware"], ["bytes_out", "Upload/exfil həcmi"], ["user-agent", "Brauzer deyilsə (curl, rclone, PowerShell) — diqqət"], ["content-type", "application/hta, x-msdownload, octet-stream"]]),
        S("Şübhəli şablonlar",
          "• Brauzer olmayan UA (powershell, certutil, curl, python-requests, rclone) iş stansiyasından.\n• Yeni/qeydsiz domenlərdən icra olunan fayl (exe, dll, hta, js, iso, zip).\n• Bulud fayl paylaşımına böyük upload, xüsusən iş saatından kənar.\n"
          "• Eyni URI-yə müntəzəm sorğular (beacon).\n• Çoxlu 407/403 — proxy-dən keçməyə çalışan proqram.\n• Pastebin, Discord CDN, Telegram API kimi \"legitim\" servislərdən payload.",
          note="rclone — legitim bulud sinxronizasiya aləti, amma ransomware qrupları exfiltration üçün tez-tez istifadə edir. Kontekst: kim, hara, nə qədər, nə vaxt?", kind="soc"),
    ],
    [
        Q("q1", "Proxy logunda bytes_out=1873400112 nə qədərdir?", ["1.8 KB", "~1.75 GB", "18 MB", "187 MB"], 1, "1 873 400 112 bayt ≈ 1.75 GiB."),
        Q("q2", "Hansı user-agent iş stansiyası üçün ən şübhəlidir?", ["Mozilla/5.0 ... Edge/131", "rclone/v1.68 (fayl paylaşımına gecə upload)", "Microsoft-Delivery-Optimization", "Windows-Update-Agent"], 1, "Kontekstlə birlikdə."),
        Q("q3", "TLS inspection olmayan proxy HTTPS sorğusu üçün nəyi görür?", ["Tam URL və gövdə", "Yalnız CONNECT host:443, bayt və vaxt", "Heç nə", "Parolları"], 1, "Məzmun şifrəlidir."),
    ],
)

DNSLOG = L(
    "dns-dhcp-logs", "DNS və DHCP logları",
    "DNS logu host-un hansı domenləri soruşduğunu göstərir — şifrəli trafikdən əvvəl niyyətin izi. DHCP logu isə IP-ni MAC və host adına bağlayır. IP-lər dəyişdiyi üçün hər IP-ni HADİSƏ ANINDAKI lease ilə müəyyən etmək lazımdır.",
    [
        S("DNS şablonları",
          "DNS logu mənbələri: DNS serverin query logu (Windows DNS debug/analytical, BIND, Infoblox), endpoint-də Sysmon Event 22 (hansı proses soruşub!), Zeek dns.log, protective DNS (Umbrella, Quad9) logları.",
          table=[["Şablon", "Mənası"], ["Bir host-dan çoxlu NXDOMAIN, təsadüfi adlar", "DGA (domain generation algorithm) — zərərli proqram C2 axtarır"], ["Uzun, yüksək entropiyalı subdomain-lər, TXT", "DNS tunneling (Modul 20)"],
                 ["Yeni qeydiyyatlı domen, ilk dəfə görünür", "Fişinq/C2 ehtimalı"], ["Daxili resolver-dən yan keçən 53/853/DoH", "Siyasətdən yayınma"], ["Çox qısa TTL, IP tez dəyişir", "Fast-flux"]],
          code="Windows DNS debug:  15.12.2026 01:03:11 0F3C PACKET UDP Rcv 192.168.10.62 51a2 Q [0001 D NOERROR] A (11)qkzvbtrmwpe(3)com(0)\n"
               "BIND query log:     15-Dec-2026 01:03:11.204 client 192.168.10.62#53110 (qkzvbtrmwpe.com): query: qkzvbtrmwpe.com IN A + (192.168.10.53)\n"
               "Sysmon Event 22:    Image=C:\\Users\\Public\\svch0st.exe QueryName=qkzvbtrmwpe.com QueryStatus=9003 (NXDOMAIN)"),
        S("DHCP: IP → host → istifadəçi",
          "Windows DHCP audit log (C:\\Windows\\System32\\dhcp\\DhcpSrvLog-*.log): ID 10 — yeni lease, 11 — yeniləmə, 12 — buraxma, 13 — IP artıq istifadədə. Sahələr: tarix, vaxt, IP, host adı, MAC. Sonra host adı → AD logon (4624) ilə istifadəçi.",
          code="10,12/14/26,23:58:02,Assign,192.168.10.44,PC-HR-04.corp.example,001A2B3C4D44,\n12,12/15/26,08:31:40,Release,192.168.10.44,PC-HR-04.corp.example,001A2B3C4D44,\n10,12/15/26,08:45:12,Assign,192.168.10.44,PC-SALES-11.corp.example,001A2B3C4D11,",
          note="Yuxarıdakı nümunədə 192.168.10.44 gecə PC-HR-04, səhər 08:45-dən sonra isə PC-SALES-11-dir. 01:12-dəki hadisəni PC-SALES-11-ə yazmaq — günahsız istifadəçini təqsirləndirmək olardı.", kind="warn"),
    ],
    [
        Q("q1", "Bir host-dan dəqiqədə 300 NXDOMAIN, adlar qkzvbtrmwpe.com kimi. Bu?", ["Normal", "DGA — zərərli proqram əlçatan C2 domeni axtarır", "DHCP problemi", "NTP"], 1, "Təsadüfi adlar + NXDOMAIN."),
        Q("q2", "IP-ni host-a bağlayarkən ən vacib qayda?", ["Son lease-ə baxmaq", "Hadisə anında etibarlı olan lease-ə baxmaq", "DNS-ə baxmaq", "MAC-ı təxmin etmək"], 1, "IP-lər yenidən verilir."),
        Q("q3", "Sysmon Event 22-nin DNS server logundan üstünlüyü?", ["Daha qısadır", "Sorğunu hansı prosesin etdiyini göstərir", "Şifrəlidir", "NXDOMAIN göstərmir"], 1, "Image sahəsi."),
    ],
)

FLOW = L(
    "vpn-netflow", "VPN və NetFlow/IPFIX",
    "VPN logu xaricdən kimin, haradan, hansı cihazla qoşulduğunu və hansı daxili IP aldığını göstərir. NetFlow/IPFIX — router/firewall-un hər axın üçün xülasəsi (5-tuple, bayt, paket, başlanğıc/son vaxt) — məzmun yoxdur, amma bütün şəbəkənin \"kim kimlə nə qədər\" xəritəsi var.",
    [
        S("VPN: impossible travel və digər şablonlar",
          "Impossible travel: eyni istifadəçi 08:10-da Bakıdan, 08:40-da başqa qitədən — fiziki mümkün deyil. Diqqət: korporativ bulud proxy və ya mobil operator IP-ləri yanlış geo verə bilər. Digər: çoxlu uğursuz → uğur, yeni cihaz, hosting/VPS ASN, iş saatından kənar, eyni hesabla paralel sessiyalar.",
          code="08:10:02Z user=r.quliyev src=192.0.2.15 geo=AZ/Baku asn=Local-ISP result=SUCCESS mfa=push_approved device=LAPTOP-RQ\n08:40:47Z user=r.quliyev src=198.51.100.201 geo=NL/Amsterdam asn=VPS-Hosting result=SUCCESS mfa=push_approved device=unknown"),
        S("NetFlow analizi",
          "Sahələr: start, end, src, sport, dst, dport, proto, packets, bytes, flags. İstifadə: top talkers (ən çox bayt), uzunmüddətli axınlar, müntəzəm qısa axınlar (beacon: eyni dst, eyni ölçü, sabit interval), daxili host-lar arası gözlənilməz əlaqələr (SMB/RDP), xarici IP-yə böyük çıxış.",
          code="start                 src             sport  dst            dport proto bytes     pkts\n2026-12-15T01:00:00Z  192.168.10.62   51001  203.0.113.90   443   TCP   1 912     9\n"
               "2026-12-15T01:05:00Z  192.168.10.62   51007  203.0.113.90   443   TCP   1 908     9\n2026-12-15T01:10:00Z  192.168.10.62   51013  203.0.113.90   443   TCP   1 915     9",
          note="MFA push \"approved\" olsa da, ikinci girişdə istifadəçi telefona gələn push-u səhvən təsdiqləmiş ola bilər (MFA fatigue). İstifadəçi ilə yoxlamaq lazımdır.", kind="soc"),
    ],
    [
        Q("q1", "NetFlow-da hansı məlumat YOXDUR?", ["Bayt sayı", "Paketin məzmunu (payload)", "Port", "Vaxt"], 1, "Yalnız metadata."),
        Q("q2", "Hər 5 dəqiqədən bir eyni xarici IP-yə ~1.9 KB axın. Bu?", ["Exfil", "Beaconing şübhəsi", "Port scan", "DHCP"], 1, "Müntəzəm, kiçik, eyni təyinat."),
        Q("q3", "Impossible travel alertində false positive səbəbi ola bilər?", ["Heç vaxt", "Korporativ VPN/bulud proxy və ya yanlış geo-IP verilənləri", "NTP", "DHCP"], 1, "Kontekst yoxlanılır."),
    ],
)

CORR = L(
    "correlation", "Korrelyasiya, pivot və zaman xətti",
    "Bir log nadir hallarda bütün hekayəni danışır. Pivot: bir artefaktdan (IP, domen, istifadəçi, hash) digər mənbələrə keçmək. Zaman xətti: bütün hadisələri UTC-də sıralayıb hücum mərhələlərini (giriş → icra → C2 → kəşfiyyat → yayılma → exfil) çıxarmaq.",
    [
        S("Pivot zənciri",
          "IDS alerti (IP) → DHCP (host) → AD 4624 (istifadəçi) → proxy (istifadəçinin URL-ləri) → DNS (domenlər) → firewall/NetFlow (eyni domen/IP-yə başqa kim qoşulub?) → EDR (proses). Hər addımda vaxt pəncərəsini dar saxlayın (±15 dəqiqə).",
          table=[["Artefakt", "Növbəti mənbə"], ["IP", "DHCP/VPN → host/istifadəçi"], ["Host", "EDR, AD logon"], ["Domen", "DNS, proxy, TI"], ["Xarici IP", "Firewall, NetFlow, TI"], ["İstifadəçi", "VPN, proxy, e-poçt, AD"]]),
        S("SIEM sorğuları",
          "Hər SIEM-in dili fərqlidir, məntiq eynidir: mənbəni seç → filtr → sahələr üzrə qruplaşdır və say → sırala → hədd tətbiq et.",
          code="SPL (Splunk):\nindex=proxy user=m.aliyev earliest=\"12/15/2026:00:00:00\" | stats sum(bytes_out) AS out BY dest_host | sort -out\n"
               "index=dns query=*cdn-metrics.example | stats count BY src_ip\n\nKQL (Microsoft Sentinel):\nDnsEvents | where Name endswith \"cdn-metrics.example\" | summarize count() by ClientIP\n"
               "CommonSecurityLog | where DeviceAction == \"deny\" and DestinationPort == 445 | summarize dcount(DestinationIP) by SourceIP | where dcount_DestinationIP > 20",
          note="Sorğunu yazmaqdan əvvəl sualı yazın: \"Bu gecə kim fayl paylaşım saytına 100 MB-dan çox göndərib?\" Sual dəqiqdirsə, sorğu sadədir.", kind="tip"),
    ],
    [
        Q("q1", "IDS alertində yalnız 192.168.10.62 var. İstifadəçini tapmaq üçün düzgün ardıcıllıq?", ["TI → firewall", "DHCP (hadisə anı) → host → AD logon → istifadəçi", "NetFlow → DNS", "Proxy → NTP"], 1, "IP → host → istifadəçi."),
        Q("q2", "\"stats dc(dest_ip) BY src_ip\" nəyi hesablayır?", ["Bayt", "Hər mənbənin neçə fərqli təyinata qoşulduğunu", "Vaxt", "Port sayı"], 1, "distinct count."),
        Q("q3", "Zaman xəttində niyə hər şey UTC-yə çevrilir?", ["Gözəl görünür", "Fərqli zonalı mənbələrin hadisələrini düzgün ardıcıllıqla sıralamaq üçün", "SIEM tələb etmir", "Fərq etməz"], 1, "Vahid vaxt oxu."),
    ],
)

LESSONS = (BASICS, FW, PROXY, DNSLOG, FLOW, CORR)

FAQ = (
    ("Hansı loglar ən vacibdir, əgər hamısını toplaya bilmiriksə?", "Adətən: identity (AD/IdP), EDR, DNS, proxy/SWG, firewall (xüsusən deny + perimetr allow), VPN, DHCP. NetFlow ucuz və geniş görünürlük verir."),
    ("Logları nə qədər saxlamaq lazımdır?", "Tənzimləmə və siyasətdən asılıdır; insidentlər çox vaxt həftələr sonra aşkarlanır — 90 gün \"isti\", 1 il \"soyuq\" yaddaş tez-tez istifadə olunan nümunədir."),
    ("Firewall allow loglarını yazmaq lazımdırmı? Çox həcmlidir.", "Perimetr və seqmentlər arası allow logları araşdırma üçün kritikdir (exfil həcmi, C2 əlaqəsi). Daxili səs-küylü qaydalar üçün NetFlow alternativ ola bilər."),
    ("DHCP logu yoxdursa, IP-ni host-a necə bağlayım?", "AD logon (4624 Source Network Address), EDR telemetriyası, DNS dynamic update, switch MAC/ARP cədvəlləri, NAC/RADIUS logları."),
    ("SPL və KQL öyrənmək vacibdirmi?", "Bəli — SOC işinin böyük hissəsi sorğu yazmaqdır. Əsaslar oxşardır: filtr → sahələr → stats/summarize → sort → where."),
    ("Proxy logunda HTTPS URL-in tam yolu niyə görünmür?", "TLS inspection yoxdursa, proxy yalnız CONNECT host:443 görür. Tam URL üçün inspection lazımdır (siyasət və istisnalarla)."),
    ("Ən çox edilən səhvlər hansılardır?", "Vaxt zonasını qarışdırmaq; IP-ni hazırkı lease ilə bağlamaq; bir mənbəyə əsasən qərar vermək; allow = təhlükəsiz düşünmək; sorğu vaxt pəncərəsini çox geniş/dar seçmək; IOC-ları sənədləşdirməmək."),
)

LAB = (
    T("n1", "evidence", "Bu ASA logunda bloklanan əlaqənin təyinat portu?", "dst outside:198.51.100.7/4444 — 4444 (Metasploit default portu kimi tanınır), bloklanıb.", accept=("4444",),
      evidence="Dec 15 2026 01:14:05: %ASA-4-106023: Deny tcp src inside:192.168.10.31/50301 dst outside:198.51.100.7/4444 by access-group \"IN\" [0x0, 0x0]"),
    T("n2", "evidence", "FortiGate loglarına görə 192.168.10.62 neçə fərqli daxili host-a 445 portunda qoşulmağa çalışıb?", "4 fərqli dstip (.20, .21, .22, .23) — hamısı 445, deny; horizontal SMB scan.", accept=("4",),
      evidence="date=2026-12-15 time=01:20:01 srcip=192.168.10.62 dstip=192.168.10.20 dstport=445 action=\"deny\" policyid=31\n"
               "date=2026-12-15 time=01:20:01 srcip=192.168.10.62 dstip=192.168.10.21 dstport=445 action=\"deny\" policyid=31\n"
               "date=2026-12-15 time=01:20:02 srcip=192.168.10.62 dstip=192.168.10.22 dstport=445 action=\"deny\" policyid=31\n"
               "date=2026-12-15 time=01:20:02 srcip=192.168.10.62 dstip=192.168.10.20 dstport=445 action=\"deny\" policyid=31\n"
               "date=2026-12-15 time=01:20:03 srcip=192.168.10.62 dstip=192.168.10.23 dstport=445 action=\"deny\" policyid=31"),
    T("n3", "evidence", "ASA Teardown logunda xarici host-a nə qədər məlumat göndərilib (bytes)?", "bytes 1873400112 (~1.75 GB), müddət 1:42:07 — böyük çıxış.", accept=("1873400112", "1.75 gb", "~1.75 gb", "1,75 gb"),
      evidence="Dec 15 2026 03:24:17: %ASA-6-302014: Teardown TCP connection 88123 for outside:198.51.100.240/443 to inside:192.168.10.57/52110 duration 1:42:07 bytes 1873400112 TCP FINs"),
    T("n4", "evidence", "Proxy loguna görə icra olunan faylı yeni domendən kim yükləyib? (istifadəçi adı)", "l.rzayeva — application/hta, invoice-docs-review.example (Newly Registered).", accept=("l.rzayeva",),
      evidence="time=2026-12-15T00:59:12+04:00 user=t.babayeva src=192.168.10.40 method=GET url=https://www.example.com/news category=\"News\" action=allow ct=text/html\n"
               "time=2026-12-15T01:00:05+04:00 user=l.rzayeva src=192.168.10.31 method=GET url=http://invoice-docs-review.example/docs/Invoice_2026_12.hta category=\"Newly Registered Domain\" action=allow ct=application/hta bytes_in=7342\n"
               "time=2026-12-15T01:02:44+04:00 user=k.huseynov src=192.168.10.36 method=GET url=https://updates.vendor.example/agent.msi category=\"Software Updates\" action=allow ct=application/x-msi"),
    T("n5", "evidence", "Proxy logunda hansı istifadəçinin fəaliyyəti exfiltration-a ən çox bənzəyir?", "m.aliyev — gecə 01:42, rclone UA, File Sharing kateqoriyası, bytes_out ~1.75 GB.",
      options=("t.babayeva — xəbər saytı", "m.aliyev — gecə rclone ilə fayl paylaşımına 1.75 GB upload", "k.huseynov — yeniləmə", "Heç biri"), correct=1,
      evidence="time=2026-12-15T01:42:10+04:00 user=m.aliyev src=192.168.10.57 method=POST url=https://files-share.example/upload category=\"File Sharing\" action=allow bytes_out=1873400112 ua=\"rclone/v1.68\"\n"
               "time=2026-12-15T10:15:00+04:00 user=t.babayeva src=192.168.10.40 method=POST url=https://crm.corp.example/api/save category=\"Business\" action=allow bytes_out=48211 ua=\"Mozilla/5.0 Edge/131\""),
    T("n6", "evidence", "Bu DNS loglarında DGA davranışı göstərən host (IP)?", "192.168.10.62 — qısa müddətdə çoxlu təsadüfi adlı NXDOMAIN; nəhayət bir domen (pjxkqvlaze.com) həll olunur — C2 tapılıb.", accept=("192.168.10.62",),
      evidence="01:03:11 client 192.168.10.62 query qkzvbtrmwpe.com A -> NXDOMAIN\n01:03:11 client 192.168.10.62 query wdhnfyqxzoa.net A -> NXDOMAIN\n01:03:12 client 192.168.10.40 query www.example.com A -> 198.51.100.80\n"
               "01:03:12 client 192.168.10.62 query trmzlbvkqje.org A -> NXDOMAIN\n01:03:12 client 192.168.10.62 query ylqpvnsdxka.com A -> NXDOMAIN\n01:03:13 client 192.168.10.62 query pjxkqvlaze.com A -> 203.0.113.90"),
    T("n7", "evidence", "DGA-nın sonunda tapılan C2 IP-si?", "pjxkqvlaze.com → 203.0.113.90; NetFlow-da həmin IP-yə 5 dəqiqəlik axınlar var.", accept=("203.0.113.90",),
      evidence="01:03:13 client 192.168.10.62 query pjxkqvlaze.com A -> 203.0.113.90 (TTL 60)"),
    T("n8", "evidence", "01:12-də (14.12 gecəsi→15.12) 192.168.10.44 hansı host idi?", "23:58-də PC-HR-04-ə verilib, 08:31-də buraxılıb — 01:12-də PC-HR-04. PC-SALES-11 yalnız 08:45-dən sonra.", accept=("pc-hr-04", "pc-hr-04.corp.example"),
      evidence="10,12/14/26,23:58:02,Assign,192.168.10.44,PC-HR-04.corp.example,001A2B3C4D44,\n11,12/15/26,03:58:02,Renew,192.168.10.44,PC-HR-04.corp.example,001A2B3C4D44,\n12,12/15/26,08:31:40,Release,192.168.10.44,PC-HR-04.corp.example,001A2B3C4D44,\n10,12/15/26,08:45:12,Assign,192.168.10.44,PC-SALES-11.corp.example,001A2B3C4D11,"),
    T("n9", "evidence", "VPN loglarında hansı istifadəçi üçün impossible travel var?", "r.quliyev — 08:10Z Bakı, 08:40Z Amsterdam (VPS hosting), naməlum cihaz, 30 dəqiqə fərq.", accept=("r.quliyev",),
      evidence="08:02:11Z user=s.hasanli   src=192.0.2.44     geo=AZ/Baku      result=SUCCESS device=LAPTOP-SH\n08:10:02Z user=r.quliyev   src=192.0.2.15     geo=AZ/Baku      result=SUCCESS device=LAPTOP-RQ\n"
               "08:22:40Z user=s.hasanli   src=192.0.2.44     geo=AZ/Baku      result=SUCCESS device=LAPTOP-SH (reconnect)\n08:40:47Z user=r.quliyev   src=198.51.100.201 geo=NL/Amsterdam asn=VPS-Hosting result=SUCCESS mfa=push_approved device=unknown"),
    T("n10", "evidence", "NetFlow-a görə hansı daxili host beacon edir (IP)?", "192.168.10.62 → 203.0.113.90:443 hər 5 dəqiqədən bir, ~1.9 KB, 9 paket — sabit şablon.", accept=("192.168.10.62",),
      evidence="start                 src             dst            dport bytes   pkts\n2026-12-14T21:05:00Z  192.168.10.62   203.0.113.90   443   1912    9\n2026-12-14T21:07:13Z  192.168.10.40   198.51.100.80  443   48210   61\n"
               "2026-12-14T21:10:00Z  192.168.10.62   203.0.113.90   443   1908    9\n2026-12-14T21:15:00Z  192.168.10.62   203.0.113.90   443   1915    9\n2026-12-14T21:16:41Z  192.168.10.40   198.51.100.80  443   3302    12\n2026-12-14T21:20:00Z  192.168.10.62   203.0.113.90   443   1911    9"),
    T("n11", "evidence", "Beacon intervalı neçə dəqiqədir?", "21:05, 21:10, 21:15, 21:20 — 5 dəqiqə (300 s).", accept=("5", "5 dəqiqə", "300", "300 s"),
      evidence="21:05:00Z, 21:10:00Z, 21:15:00Z, 21:20:00Z — 192.168.10.62 → 203.0.113.90:443"),
    T("n12", "evidence", "FortiGate: date=2026-12-15 time=01:20:01 tz=\"+0400\". Bu hadisə UTC-də nə vaxtdır? (SS:DD:ss)", "01:20:01 − 4 saat = 21:20:01 UTC, 14 dekabr.", accept=("21:20:01", "21:20:01z", "2026-12-14 21:20:01", "2026-12-14t21:20:01z")),
    T("n13", "evidence", "Bu SPL sorğusu nə tapır?", "Son 1 saatda deny alan və 20-dən çox fərqli təyinata qoşulmağa çalışan mənbələr — scan aşkarlaması.",
      options=("Ən çox bayt göndərənlər", "20-dən çox fərqli təyinata deny alan mənbələr (scan)", "DNS xətaları", "VPN girişləri"), correct=1,
      evidence="index=fw action=deny earliest=-1h | stats dc(dest_ip) AS hosts BY src_ip | where hosts > 20"),
    T("n14", "evidence", "Hansı KQL sorğusu cdn-metrics.example domenini soruşan bütün host-ları sayır?", "DnsEvents | where Name endswith \"cdn-metrics.example\" | summarize count() by ClientIP.",
      options=("CommonSecurityLog | where DestinationPort == 53", "DnsEvents | where Name endswith \"cdn-metrics.example\" | summarize count() by ClientIP", "SigninLogs | where UserPrincipalName == \"cdn-metrics\"", "DnsEvents | take 10"), correct=1),
    T("n15", "evidence", "IDS alerti 192.168.10.62-ni göstərir. DHCP və AD loglarına görə həmin anda kim daxil olub? (istifadəçi)", "01:03 → DHCP: PC-FIN-14; AD 4624: PC-FIN-14-də 00:41-dən a.nasirova (logon type 2). Hücum anında aktiv sessiya a.nasirova-nındır.", accept=("a.nasirova",),
      evidence="IDS:  2026-12-15 01:03:40 AZT  ET MALWARE DGA-like NXDOMAIN burst  src=192.168.10.62\n"
               "DHCP: 10,12/14/26,18:10:44,Assign,192.168.10.62,PC-FIN-14.corp.example,001A2B3C4D62,\n"
               "AD:   4624  2026-12-14 17:20:03 AZT  Workstation=PC-FIN-14  TargetUserName=e.quliyev  LogonType=2\n"
               "AD:   4634  2026-12-14 18:02:11 AZT  Workstation=PC-FIN-14  TargetUserName=e.quliyev  (logoff)\n"
               "AD:   4624  2026-12-15 00:41:55 AZT  Workstation=PC-FIN-14  TargetUserName=a.nasirova  LogonType=2"),
    T("n16", "evidence", "Bu hadisələrin düzgün xronoloji ardıcıllığı (UTC)?", "Hamısını UTC-yə çevirib sırala: B (20:41Z logon) → C (21:00Z download) → A (21:03Z DGA) → D (21:20Z scan).",
      options=("A → B → C → D", "B → C → A → D", "C → B → D → A", "D → A → C → B"), correct=1,
      evidence="A) IDS DGA alert         2026-12-15T01:03:40+04:00\nB) AD logon a.nasirova    2026-12-14T20:41:55Z\nC) Proxy .hta download    2026-12-15 01:00:05 AZT\nD) Firewall 445 deny      date=2026-12-14 time=21:20:01 (UTC)"),
)

SOC = Soc(
    "Gecə 1.75 GB: insider, yoxsa ələ keçmiş hesab?",
    "DLP yoxdur, amma firewall-un həcm qaydası gecə 03:24-də böyük çıxış haqqında alert verib. Bir neçə mənbədən sintetik logları korrelyasiya edib nə baş verdiyini müəyyənləşdirin.",
    (
        ("Firewall və proxy (sintetik)",
         "ASA  Dec 15 2026 03:24:17 AZT  %ASA-6-302014 Teardown TCP outside:198.51.100.240/443 to inside:192.168.10.57/52110 duration 1:42:07 bytes 1873400112\n"
         "Proxy 2026-12-15T01:42:10+04:00 user=m.aliyev src=192.168.10.57 POST https://files-share.example/upload category=\"File Sharing\" bytes_out=1873400112 ua=\"rclone/v1.68\"\n"
         "DNS  01:42:05 AZT client 192.168.10.57 query files-share.example -> 198.51.100.240"),
        ("VPN, DHCP, AD (sintetik)",
         "VPN   2026-12-14T21:31:02Z user=m.aliyev src=198.51.100.201 geo=NL/Amsterdam asn=VPS-Hosting result=SUCCESS mfa=push_approved (3 push göndərilib: 2 rədd, 1 təsdiq) device=unknown assigned_ip=10.8.0.41\n"
         "DHCP  10,12/14/26,08:02:10,Assign,192.168.10.57,PC-ENG-03.corp.example,001A2B3C4D57,\n"
         "AD    4624 2026-12-15 01:33:40 AZT Workstation=PC-ENG-03 TargetUserName=m.aliyev LogonType=10 (RDP) IpAddress=10.8.0.41\n"
         "EDR   2026-12-15 01:38:12 AZT PC-ENG-03 process=rclone.exe parent=powershell.exe cmd=\"rclone copy D:\\Projects\\ remote:bk --transfers 8\" (fayl C:\\Users\\Public\\rclone.exe, ilk dəfə görünür)"),
        ("Kontekst",
         "m.aliyev — mühəndis, bu həftə məzuniyyətdədir (Bakıda). Telefonla əlaqə: \"gecə telefonuma bir neçə bildiriş gəldi, yuxulu idim, birini təsdiqlədim\".\nD:\\Projects — layihə sənədləri (məxfi).\nfiles-share.example — şirkətdə istifadəsi icazəli deyil."),
    ),
    (
        T("q1", "evidence", "Bu hadisə insider (m.aliyev özü) yoxsa ələ keçmiş hesabdır?", "Ələ keçmiş hesab: VPS-dən VPN, MFA fatigue (2 rədd + 1 təsdiq, istifadəçi təsdiqləyir), naməlum cihaz, istifadəçi məzuniyyətdə.",
          options=("Insider — istifadəçi özü fayl göndərib", "Ələ keçmiş hesab — MFA fatigue ilə VPN, sonra RDP və rclone ilə exfil", "False positive — yedəkləmə", "Məlumat azdır"), correct=1),
        T("q2", "evidence", "Hücumçu PC-ENG-03-ə necə daxil olub?", "VPN (10.8.0.41) → RDP (LogonType=10, IpAddress=10.8.0.41) — PC-ENG-03-ə m.aliyev hesabı ilə.",
          options=("Fiziki olaraq ofisdə", "VPN-dən aldığı 10.8.0.41 ilə RDP (LogonType 10)", "E-poçt", "USB"), correct=1),
        T("q3", "evidence", "Hansı alət və hansı qovluq exfiltration üçün istifadə olunub?", "rclone.exe (C:\\Users\\Public, ilk dəfə), D:\\Projects\\ → remote:bk (files-share.example).",
          options=("robocopy, C:\\Windows", "rclone, D:\\Projects", "ftp.exe, Desktop", "OneDrive, Documents"), correct=1),
        T("q4", "evidence", "Exfiltration-un UTC başlanğıc vaxtı (proxy sorğusu)? (SS:DD:ss)", "01:42:10+04:00 → 21:42:10Z (14 dekabr).", accept=("21:42:10", "21:42:10z", "2026-12-14t21:42:10z", "2026-12-14 21:42:10")),
        T("q5", "evidence", "Dərhal addımlar?", "VPN sessiyasını kəs, hesabı blokla/parolu sıfırla, MFA-nı number matching-ə keçir, PC-ENG-03-ü izolə et, rclone konfiqurasiyasını (remote, açarlar) EDR ilə topla, files-share.example-i blokla və provayderə bildir, məlumat sızması prosedurunu (hüquq, rəhbərlik) başlat, 198.51.100.201 üzrə başqa hesabları yoxla.",
          options=("Yalnız rclone-u silmək",
                   "VPN sessiyasını kəsmək, m.aliyev-in hesabını bloklayıb parolu və MFA qeydiyyatını sıfırlamaq (number matching), PC-ENG-03-ü izolə etmək, rclone konfiqurasiyasını və prosesləri EDR ilə toplamaq, files-share.example-i bloklamaq, 198.51.100.201-dən digər girişləri ov etmək, məlumat sızması üçün hüquq/rəhbərliyə eskalasiya",
                   "İstifadəçini işdən çıxarmaq", "Firewall qaydasını söndürmək"), correct=1),
    ),
    "UTC zaman xətti qurun, hesabın necə ələ keçdiyini, exfil yolunu, həcmini və tədbirləri yazın.",
    "UTC zaman xətti: 21:31:02Z m.aliyev hesabı ilə VPS (198.51.100.201, NL) mənbəyindən VPN girişi — 3 MFA push, 2 rədd, 1 təsdiq (istifadəçi yuxulu halda təsdiqləyib — MFA fatigue), naməlum cihaz, 10.8.0.41 verilib. 21:33:40Z 10.8.0.41-dən PC-ENG-03-ə RDP (4624 LogonType 10). "
    "21:38:12Z powershell → C:\\Users\\Public\\rclone.exe copy D:\\Projects\\. 21:42:05Z files-share.example DNS sorğusu, 21:42:10Z proxy POST başlayır, 23:24:17Z ASA Teardown — 1 873 400 112 bayt (~1.75 GB), 1 saat 42 dəqiqə.\n"
    "Nəticə: insider deyil, ələ keçmiş hesab (parol əvvəlcədən sızıb, MFA fatigue ilə yan keçilib). Tədbirlər: sessiyanı kəsmək, hesabı bloklayıb parol və MFA qeydiyyatını sıfırlamaq, number matching/FIDO2; PC-ENG-03-ü izolə edib EDR ilə rclone.conf və digər artefaktları toplamaq; "
    "files-share.example və 198.51.100.201-i bloklamaq, eyni IP-dən başqa hesab girişlərini ov etmək; VPN-də hosting ASN-lərinə məhdudiyyət; icazəsiz fayl paylaşım kateqoriyasını bloklamaq; məlumat sızması üçün hüquq və rəhbərliyə eskalasiya, sızan layihələrin siyahısını çıxarmaq.",
    ("Ələ keçmiş hesab, MFA fatigue", "VPN 10.8.0.41 → RDP PC-ENG-03", "rclone D:\\Projects → files-share.example", "~1.75 GB, 21:42Z–23:24Z", "Sessiya kəs, MFA sıfırla, izolə, ov, eskalasiya"),
)

MODULE = TrackModule(
    key="net-logs", num=21, category="soc", title="Network Logs Analysis", title_az="Şəbəkə loglarının analizi", icon="📜",
    summary="Log formatları və normallaşdırma, vaxt zonaları, firewall (ASA, FortiGate, Palo Alto), proxy/SWG, DNS (DGA, tunneling), DHCP (IP → host), VPN (impossible travel, MFA fatigue) və NetFlow logları, "
            "pivot, zaman xətti və SIEM sorğuları (SPL, KQL) — gecə exfiltration araşdırması ilə.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=(), cli="",
    real_tools=(("Splunk SPL", "index=fw action=deny | stats dc(dest_ip) BY src_ip", "Scan aşkarlama"), ("Microsoft Sentinel KQL", "DnsEvents | summarize count() by ClientIP", "DNS ovu"),
                ("Windows DHCP", "C:\\Windows\\System32\\dhcp\\DhcpSrvLog-*.log", "IP → host"), ("Cisco ASA", "%ASA-6-302014 Teardown ... bytes", "Çıxış həcmi"),
                ("nfdump", "nfdump -R flows/ -s dstip/bytes -n 10", "NetFlow top talkers")),
    soc=SOC, platform=(("Learning: SIEM", "/learning/topics/siem"),),
)
