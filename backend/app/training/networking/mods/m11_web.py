"""Module 11: HTTP, HTTPS, TLS and Proxy (artifact topic 5, web half: HTTP and web server, HTTPS/TLS handshake, the full browsing
sequence, lab 5 web part, PDU fields, HTTP threats and SSL stripping, troubleshooting; plus the v1 web lesson and new material on
certificates, proxies, load balancers and web logs). All hosts, logs and captures are synthetic lab data."""
from __future__ import annotations

from app.training.networking.model import P
from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

HTTP = L(
    "http", "HTTP və Web Server",
    "HTTP — veb səhifəni almaq üçün protokol: client GET göndərir, server 200 OK + HTML qaytarır. TCP 80, məlumat açıq mətndir, protokol stateless-dir.",
    [
        S("Client-server və sorğu",
          "Web server (Apache, Nginx, IIS; PT-də Server-PT → HTTP) TCP 80 (HTTP) və 443 (HTTPS) portlarında dinləyir. Brauzer (client) request göndərir, server response qaytarır.\n"
          "• Metodlar: GET (al), POST (məlumat göndər — form, login), PUT, DELETE, HEAD, OPTIONS.\n"
          "• Header-lər: Host (eyni IP-də çoxlu sayt üçün vacib), Cookie, User-Agent, Content-Type, Referer, Authorization.\n"
          "• HTTP stateless-dir: hər sorğu müstəqildir; istifadəçini \"tanımaq\" üçün cookie və sessiya identifikatorları istifadə olunur.\n"
          "• Versiyalar: HTTP/1.1 (TCP), HTTP/2 (TCP, multiplexing), HTTP/3 (QUIC — UDP 443).",
          "HTTP açıqcadır — poçtalyon da oxuya bilər.",
          code="GET /index.html HTTP/1.1\nHost: www.netlab.local\nUser-Agent: Mozilla/5.0\nAccept: text/html\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: session=9f3a...\nContent-Length: 512\n\n<html>...</html>"),
        S("Status kodları",
          "Status kodu cavabın ilk sətrindədir və SOC-da web loglarının əsas sahəsidir.",
          table=[["Sinif", "Mənası", "Nümunələr", "SOC baxışı"], ["1xx", "Məlumat", "101 Switching Protocols (WebSocket)", "—"],
                 ["2xx", "Uğur", "200 OK, 201 Created, 204 No Content", "Uğurlu login, uğurlu upload"], ["3xx", "Yönləndirmə", "301 Moved Permanently, 302 Found, 304 Not Modified", "Login-dən sonra 302 tez-tez uğur deməkdir"],
                 ["4xx", "Client xətası", "400, 401 Unauthorized, 403 Forbidden, 404 Not Found, 429 Too Many Requests", "Çoxlu 401 — brute force; çoxlu 404 — skan/directory brute force"],
                 ["5xx", "Server xətası", "500 Internal Server Error, 502 Bad Gateway, 503 Service Unavailable, 504 Gateway Timeout", "Ani 500-lər — exploit cəhdi və ya nasazlıq"]]),
    ],
    [
        Q("q1", "404 status kodu nə deməkdir?", ["Uğurlu", "Səhifə tapılmadı", "Server xətası", "Yönləndirmə"], 1, "404 Not Found. (V1 sualı.)"),
        Q("q2", "Login formasının məlumatını serverə göndərən tipik metod?", ["GET", "POST", "HEAD", "OPTIONS"], 1, "POST — gövdədə məlumat."),
        Q("q3", "Eyni IP-də bir neçə sayt olanda server hansı sayt istənildiyini nədən bilir?", ["User-Agent", "Host header", "Cookie", "Port"], 1, "Host header (HTTPS-də həm də SNI)."),
        Q("q4", "HTTP/3 hansı transportu istifadə edir?", ["TCP 80", "QUIC — UDP 443", "TCP 443", "SCTP"], 1, "QUIC UDP üzərindədir."),
    ],
    [PT("t5-e", "Web səhifəni dəyiş və HTTP paketini oxu", "ok", [
        ("do", "Web-Server → Services → HTTP → HTTP On. index.html → edit → <h1>Salam, NetLab!</h1> əlavə edin → Save."),
        ("do", "PC1 → Web Browser → http://www.netlab.local → Go."),
        ("sim", "Simulation → filter HTTP, TCP. Səhifəni yenidən açın; HTTP zərfinə klik."),
        ("look", "Layer 7: HTTP; Layer 4: TCP, Dst Port 80. Inbound PDU Details-də cavabda HTML məzmunu (Salam, NetLab!) açıq görünür."),
    ], "Dəyişdiyiniz səhifə açılır və HTTP trafikinin şifrələnmədiyini gördünüz.")],
)

TLS = L(
    "https-tls", "HTTPS, TLS və TLS Handshake",
    "HTTPS = HTTP + TLS, TCP 443. TLS məxfilik, bütövlük və autentifikasiya verir. Ardıcıllıq: TCP handshake → TLS handshake (ClientHello+SNI, ServerHello, sertifikat, ECDHE) → şifrəli HTTP.",
    [
        S("TLS nə verir?",
          "SSL — TLS-in köhnə, təhlükəli sayılan sələfidir (SSL 2.0/3.0 və TLS 1.0/1.1 istifadədən çıxarılıb); bu gün TLS 1.2 və TLS 1.3 istifadə olunur, amma \"SSL sertifikatı\" ifadəsi danışıq dilində qalıb.\n"
          "• Məxfilik (confidentiality) — məlumat şifrələnir (AES-GCM, ChaCha20).\n"
          "• Bütövlük (integrity) — yolda dəyişdirilsə, aşkarlanır.\n"
          "• Autentifikasiya — server X.509 sertifikatı ilə kimliyini sübut edir; sertifikatı etibarlı CA imzalayır, brauzer/OS-də bu CA-ların siyahısı (trust store) var.",
          "HTTPS möhürlü zərfdir: poçtalyon yalnız ünvanı (IP, SNI) görür, məktubu yox."),
        S("HTTPS bağlantısının ardıcıllığı",
          "• DNS: ad → IP.\n"
          "• TCP 3-way handshake (port 443): SYN → SYN-ACK → ACK.\n"
          "• TLS handshake (TLS 1.3, 1-RTT): ClientHello (versiyalar, şifrələr, key share, SNI) → ServerHello + {Certificate, CertificateVerify, Finished} → client sertifikatı yoxlayır → client Finished.\n"
          "• Hər iki tərəf Diffie-Hellman (ECDHE) ilə eyni sessiya açarını hesablayır — açar şəbəkədə göndərilmir.\n"
          "• Şifrəli HTTP (TLS Application Data).",
          table=[["", "HTTP", "HTTPS"], ["Port", "80", "443"], ["Şifrələmə", "Yoxdur — açıq mətn", "TLS ilə şifrəli"], ["Server autentifikasiyası", "Yoxdur", "Sertifikat ilə"],
                 ["Yolda dəyişdirmə", "Mümkündür və aşkarlanmır", "Aşkarlanır"], ["Dinləyən nəyi görür?", "Hər şeyi: URL, cookie, şifrə, məzmun", "IP, port, həcm, vaxt, SNI (domen adı)"],
                 ["Brauzer göstəricisi", "\"Not secure\"", "Kilid işarəsi"]]),
        S("Sertifikat: nəyə baxmalı?",
          "Sertifikatda: Subject / Subject Alternative Name (hansı domenlər üçün), Issuer (kim imzalayıb), Valid from / to (müddət), public key və imza. Brauzer zənciri (server → intermediate → root CA) trust store-a qədər yoxlayır.\n"
          "\"Your connection is not private\" — yoxlama uğursuz oldu: vaxtı bitib, başqa domen üçündür, self-signed və ya etibarsız CA. Ya server səhv konfiqurasiya edilib, ya da MITM var. İctimai Wi-Fi-da belə xəbərdarlığı keçmək təhlükəlidir.",
          code="Subject:    CN=intranet.netlab.local\nSAN:        DNS:intranet.netlab.local, DNS:portal.netlab.local\nIssuer:     CN=NetLab Internal CA\nValid from: 2026-03-01  to: 2027-03-01\nKey:        ECDSA P-256",
          note="Kilid yalnız bağlantının şifrəli olduğunu və sertifikatın həmin domen üçün verildiyini göstərir. Fırıldaqçı sayt da (netlab-login.example) pulsuz sertifikat ala bilər — domen adını oxuyun.", kind="warn"),
    ],
    [
        Q("q1", "HTTPS hansı portu işlədir?", ["80", "443", "53", "25"], 1, "HTTPS = TCP 443. (V1 sualı.)"),
        Q("q2", "HTTPS-də yolda dinləyən adətən nəyi görə bilər?", ["Şifrəni", "Cookie-ləri", "IP, port (443) və SNI-də domen adını", "HTML məzmunu"], 2, "Metadata açıq qalır (ECH istisna)."),
        Q("q3", "TLS 1.3-də sessiya açarı necə yaranır?", ["Server açarı açıq göndərir", "ECDHE ilə hər iki tərəf hesablayır — açar şəbəkədə getmir", "Parol ilə", "DNS ilə"], 1, "Diffie-Hellman."),
        Q("q4", "Brauzer \"not private\" xəbərdarlığı verir. Hansı səbəb ola bilməz?", ["Sertifikatın vaxtı bitib", "Başqa domen üçündür", "Self-signed", "Sayt HTTP/2 istifadə edir"], 3, "HTTP/2 sertifikat xətası yaratmır."),
    ],
    [PT("t5-f", "HTTPS-i aç və HTTP ilə müqayisə et", "lim", [
        ("do", "Web-Server → Services → HTTPS → On."),
        ("do", "PC1 → Web Browser → https://www.netlab.local → Go."),
        ("sim", "Simulation → filter HTTPS, TCP → səhifəni yenidən açın; HTTPS zərfinə klik."),
        ("look", "Layer 4: Dst Port 443. HTTP-dən fərqli olaraq PDU details-də səhifə məzmununu oxumaq olmur."),
    ], "Eyni sayt HTTPS ilə də açıldı; port 80 əvəzinə 443 istifadə olundu.",
        "PT HTTPS-i dəstəkləyir, amma TLS handshake mesajlarını (ClientHello, sertifikat) ayrı-ayrı göstərmir. TLS detalları üçün Wireshark-da tls.handshake filtrinə baxın (öz kompüterinizdə).")],
)

BROWSE = L(
    "browsing", "Brauzerdə domen yazanda nə baş verir?",
    "URL təhlili → cache/hosts → DNS (UDP 53, lazım olsa ARP ilə gateway) → TCP handshake → TLS → HTTP GET → cavab → əlavə resurslar.",
    [
        S("Tam ardıcıllıq",
          "• URL təhlili: protokol (https), ad (www.netlab.local), port (default 443) və yol (/). HSTS siyahısında varsa, HTTP avtomatik HTTPS-ə çevrilir.\n"
          "• DNS cache: brauzer → OS → hosts faylı.\n"
          "• DNS sorğusu (cache-də yoxdursa): DHCP-dən alınmış DNS serverə UDP 53. Server başqa şəbəkədədirsə → ARP ilə gateway-in MAC-ı → paket gateway-ə.\n"
          "• DNS cavabı → IP, TTL müddətinə cache-ə.\n"
          "• TCP handshake veb serverlə (443 və ya 80).\n"
          "• TLS handshake (HTTPS-dirsə) + sertifikat yoxlaması.\n"
          "• HTTP request (GET /) → server cavabı (200 OK + HTML).\n"
          "• Render: brauzer HTML-i oxuyur, CSS/JS/şəkillər üçün əlavə sorğular edir (bəziləri başqa domenlərə → yeni DNS sorğuları).\n"
          "• Bağlantının bağlanması və ya keep-alive ilə açıq saxlanması.",
          "Bir \"sayt açmaq\" hərəkətinin arxasında ən azı 4 protokol ardıcıl işləyir: ARP, DNS, TCP, HTTP (+TLS)."),
        S("PT Event List və PDU sahələri",
          "Simulation filtrləri DNS, TCP, HTTP (ikinci test üçün HTTPS).",
          table=[["Sıra", "Type", "Nə yoxlayırıq?"], ["1", "DNS (PC1-dən)", "DST IP 10.10.10.2, UDP DEST PORT 53, sorğu adı"], ["2", "DNS (serverdən)", "Cavabda 10.10.10.3"],
                 ["3", "TCP (3 sətir)", "SYN → SYN+ACK → ACK; DEST PORT 80"], ["4", "HTTP (PC1-dən)", "GET sorğusu"], ["5", "HTTP (serverdən)", "200 OK + HTML"], ["6", "HTTPS (ikinci test)", "DEST PORT 443; məzmun açıq görünmür"]],
          code="TCP SYN / HTTP GET — PC1, Outbound PDU Details\n  Destination IP : 10.10.10.3 (DNS-in qaytardığı)\n  TCP            : SRC PORT təsadüfi, DEST PORT 80; SEQUENCE NUM, ACK NUM, WINDOW\n"
               "  TCP Flags      : SYN 0b00000010; SYN+ACK 0b00010010; ACK 0b00010000; HTTP-də PSH+ACK\n  IP Header      : PRO 0x06 (TCP), TTL 128\n  HTTP           : GET / HTTP/1.1, Host"),
    ],
    [
        Q("q1", "Brauzer domen yazandan sonra ilk şəbəkə əməliyyatı (cache boşdursa)?", ["HTTP GET", "TCP SYN", "DNS sorğusu (lazım olsa əvvəl ARP)", "TLS ClientHello"], 2, "Əvvəl ad → IP."),
        Q("q2", "TLS handshake hansı addımdan sonra başlayır?", ["DNS-dən dərhal sonra", "TCP 3-way handshake-dən sonra", "HTTP GET-dən sonra", "ARP-dan əvvəl"], 1, "TLS TCP bağlantısının üzərində qurulur."),
    ],
    [PT("t5-g", "Bütün zənciri bir Simulation-da izlə", "ok", [
        ("do", "Bütün cihazların ARP cache-ini təmizləyin (faylı yadda saxlayıb yenidən açmaq ən etibarlı yoldur)."),
        ("sim", "Simulation → Edit Filters → ARP, DNS, TCP, HTTP."),
        ("do", "PC1 → Web Browser → http://www.netlab.local → Go."),
        ("sim", "Play (▶) basın və Event List-in dolmasına baxın."),
        ("look", "Ardıcıllıq: ARP → DNS (Query/Response) → TCP (SYN, SYN+ACK, ACK) → HTTP (GET və cavab). Last Device / At Device sütunlarına baxın."),
    ], "Bir \"sayt açmaq\" hərəkətinin arxasında 4 protokolun ardıcıl işlədiyini gördünüz.")],
)

LABWEB = L(
    "lab5-web", "Laboratoriya 5 (Web hissəsi): Web Server, HTTP və HTTPS",
    "Web-Server-də HTTP və HTTPS On, index.html dəyişikliyi; PC1 brauzerində http://, https:// və CNAME adı; Simulation-da DNS → TCP → HTTP.",
    [
        S("Web-Server konfiqurasiyası",
          "• Desktop → IP Configuration → Static (10.10.10.3/24, GW 10.10.10.1, DNS 10.10.10.2).\n"
          "• Services → HTTP → HTTP: On, HTTPS: On.\n"
          "• index.html → (edit) → məsələn <html><body><h1>NetLab Web Server</h1><p>DNS və HTTP laboratoriyası uğurludur!</p></body></html> → Save → Yes.\n"
          "PC1 → Desktop → Web Browser: http://www.netlab.local → Go; sonra https://www.netlab.local və http://portal.netlab.local. Hər üçündə yaratdığınız səhifə açılmalıdır.\n"
          "Simulation (DNS, HTTP, TCP, HTTPS): əvvəlcə DNS zərfi PC1 → R1 → DNS-Server; sonra TCP handshake PC1 ↔ Web-Server (80); HTTP request/response; HTTPS-də məzmun \"encrypted\" kimi göstərilir.",
          note="PT HTTPS-i TCP 443 üzərində ayrıca protokol tipi kimi göstərir, amma real TLS handshake-in bütün mərhələlərini göstərmir. PT HTTP server yalnız sadə statik səhifələr verir; sertifikat yoxlaması simulyasiya edilmir.", kind="pt"),
        S("Problem: DNS işləyir, səhifə açılmır",
          "Simptom: nslookup düzgün IP qaytarır, ping www.netlab.local işləyir, brauzer isə \"Request Timeout\".\n"
          "Səbəblər: Web-Server-də HTTP Off; yalnız HTTPS açıqdır, amma URL http:// ilə yazılıb (və ya əksinə); Server → Desktop → Firewall port 80/443-ü bloklayır; index.html silinib.\n"
          "Yoxlama: Server → Services → HTTP; Simulation-da TCP SYN-ə cavab gəlirmi (RST = port bağlıdır)? Həll: HTTP/HTTPS On, firewall qaydası, index.html bərpası. Test: hər iki URL açılır.",
          note="Diaqnoz pillələri: ping IP → nslookup → TCP portu (SYN/SYN-ACK yoxsa RST) → HTTP status kodu. Hər pillə problemi bir qata daraldır.", kind="tip"),
    ],
    [
        Q("q1", "nslookup və ping işləyir, brauzer timeout. Simulation-da SYN-ə RST gəlir. Səbəb?", ["DNS", "Web serverdə port 80 bağlıdır (HTTP Off və ya firewall)", "Gateway", "Kabel"], 1, "RST — port bağlı."),
        Q("q2", "Server yalnız HTTPS açıqdır, istifadəçi http:// yazır. Nəticə?", ["Səhifə açılır", "Bağlantı alınmır — 80 portunda xidmət yoxdur", "DNS xətası", "404"], 1, "Real həyatda HTTP adətən 301 ilə HTTPS-ə yönləndirmək üçün saxlanır."),
    ],
    [PT("t5-web", "Web Server-i qur və hər üç URL-i yoxla", "ok", [
        ("do", "Web-Server: HTTP On, HTTPS On, index.html dəyişdirin."),
        ("do", "PC1 brauzer: http://www.netlab.local, https://www.netlab.local, http://portal.netlab.local."),
        ("sim", "Simulation (DNS, TCP, HTTP, HTTPS): ardıcıllığı və portları yoxlayın."),
        ("do", "Web-Server-də HTTP-ni Off edin və http:// ilə yenidən yoxlayın; sonra bərpa edin."),
        ("check", "Hər üç URL səhifəni açır; HTTP Off olanda yalnız https:// işləyir."),
    ], "DNS → TCP → HTTP zəncirinin hər pilləsini ayrıca yoxladınız.")],
)

PROXY = L(
    "proxy-lb", "Proxy, Reverse Proxy, Load Balancer və WAF",
    "Forward proxy istifadəçilərin adından internetə çıxır (filtr, log); reverse proxy/load balancer serverlərin qarşısında durur (TLS, paylama); WAF veb hücumlarını süzür.",
    [
        S("Forward proxy (və Secure Web Gateway)",
          "Forward proxy istifadəçi tərəfdədir: brauzer saytlara birbaşa yox, proxy vasitəsilə çıxır (açıq konfiqurasiya, PAC faylı və ya şəffaf/transparent rejim). Proxy:\n"
          "• URL kateqoriyası və reputasiyaya görə bloklayır (zərərli, phishing, qumar);\n"
          "• hər sorğunu loglayır: istifadəçi, URL/domen, metod, status, bayt, User-Agent;\n"
          "• HTTPS üçün ya yalnız CONNECT host:443 görür (SNI), ya da TLS inspection edir (korporativ CA ilə şifrəni açıb yenidən şifrələyir).\n"
          "Bulud versiyası — Secure Web Gateway (SWG).",
          "Forward proxy şirkətin poçt şöbəsidir: bütün məktublar oradan çıxır və jurnala yazılır.",
          code="2026-12-14 10:21:07 user=a.mammadov src=10.20.5.31 CONNECT intranet.netlab.local:443 200 bytes_out=1840 bytes_in=52211 cat=Business\n"
               "2026-12-14 10:22:41 user=a.mammadov src=10.20.5.31 GET http://update.example/agent.exe 200 bytes_in=2310044 ua=\"Mozilla/5.0\" cat=Uncategorized"),
        S("Reverse proxy, load balancer və WAF",
          "• Reverse proxy server tərəfdədir: istifadəçilər bir ünvana (www.netlab.local) gəlir, reverse proxy sorğunu arxadakı serverlərdən birinə ötürür. Tez-tez TLS-i burada bitirir (TLS termination), keşləyir və server IP-lərini gizlədir.\n"
          "• Load balancer yükü serverlər arasında paylayır (round-robin, least connections), health check ilə xarab serveri çıxarır. L4 (TCP) və ya L7 (HTTP) ola bilər.\n"
          "• WAF (Web Application Firewall) HTTP sorğularını SQL injection, XSS, path traversal kimi nümunələrə görə yoxlayır və bloklayır.\n"
          "• X-Forwarded-For: reverse proxy arxasındakı serverin logunda mənbə IP proxy-nin IP-si olur; real client IP X-Forwarded-For header-ində saxlanır — SOC bunu bilməlidir.",
          table=[["", "Forward proxy", "Reverse proxy / LB"], ["Kimin tərəfində?", "İstifadəçilərin", "Serverlərin"], ["Kimi gizlədir?", "Client-ləri (internetə bir IP ilə çıxır)", "Serverləri (istifadəçi bir ünvan görür)"],
                 ["Əsas işi", "Filtr, log, TLS inspection", "Paylama, TLS termination, kəş, WAF"], ["SOC log mənbəyi", "Proxy/SWG logları", "LB/WAF və web server access logları"]],
          note="Reverse proxy arxasındakı web serverin access logunda bütün sorğular eyni IP-dən (proxy) gəlirsə, hücumçunu X-Forwarded-For sahəsindən tapın.", kind="soc"),
    ],
    [
        Q("q1", "İstifadəçilərin internetə çıxışını süzən və loglayan cihaz?", ["Reverse proxy", "Forward proxy / SWG", "Load balancer", "DNS server"], 1, "Forward proxy client tərəfdədir."),
        Q("q2", "Web server logunda bütün sorğular 10.0.0.5-dən (LB) gəlir. Real client IP harada?", ["Cookie-də", "X-Forwarded-For header-ində", "User-Agent-də", "Heç yerdə"], 1, "Reverse proxy real IP-ni XFF-ə yazır."),
        Q("q3", "SQL injection cəhdlərini HTTP səviyyəsində bloklayan?", ["Switch", "WAF", "DHCP", "NAT"], 1, "Web Application Firewall."),
    ],
)

WEBLOGS = L(
    "web-logs", "SOC: HTTP riskləri və web loglarının analizi",
    "HTTP-də kredensiallar açıq gedir; SSL stripping və session hijacking. Access logunda IP, vaxt, metod, URL, status, bayt və User-Agent — brute force, skan və exploit nümunələri buradan tapılır.",
    [
        S("HTTP üzərində məlumat oğurluğu və SSL Stripping",
          "Necə işləyir? HTTP açıq mətn olduğu üçün yoldakı istənilən dinləyən (eyni Wi-Fi, ələ keçirilmiş router) login, şifrə və cookie-ləri oxuyur. SSL stripping-də MITM hücumçusu istifadəçinin ilk HTTP sorğusunu tutur, serverlə özü HTTPS ilə, istifadəçi ilə isə HTTP ilə danışır — istifadəçi kilidin olmadığını fərq etmir. Oğurlanmış cookie ilə session hijacking edilir.\n"
          "Zəiflik: HTTP-nin şifrəsiz olması; HSTS-in olmaması; istifadəçinin ilk dəfə http:// ilə daxil olması; açıq Wi-Fi.\n"
          "Əlamətlər: daxili sistemlərdə TCP 80 üzərindən login formaları (POST), eyni sessiya cookie-sinin iki fərqli IP-dən istifadəsi, qeyri-adi coğrafi giriş.\n"
          "SOC: proxy/WAF logları, web server access logları (eyni session ID — fərqli IP/User-Agent), IDS (HTTP-də açıq mətn kredensial), NetFlow-da port 80.\n"
          "Müdafiə: hər yerdə HTTPS, 301 yönləndirmə, HSTS (preload), cookie-lərdə Secure, HttpOnly, SameSite; ictimai Wi-Fi-da VPN.\n"
          "IR: sessiyaları ləğv etmək, parolları dəyişmək, eyni cookie-nin istifadə olunduğu IP-ləri tapmaq, hücumçunun seqmentini müəyyən etmək, HTTP-ni bağlayıb HSTS tətbiq etmək."),
        S("Access logunu oxumaq",
          "Combined log formatı: client IP, vaxt, \"metod URL protokol\", status, bayt, \"Referer\", \"User-Agent\".",
          code="10.20.5.31 - - [14/Dec/2026:10:21:07 +0400] \"GET /portal/ HTTP/1.1\" 200 5120 \"-\" \"Mozilla/5.0\"\n"
               "203.0.113.45 - - [14/Dec/2026:03:12:01 +0400] \"POST /login HTTP/1.1\" 401 312 \"-\" \"python-requests/2.31\"\n"
               "203.0.113.45 - - [14/Dec/2026:03:12:02 +0400] \"POST /login HTTP/1.1\" 401 312 \"-\" \"python-requests/2.31\"\n"
               "203.0.113.45 - - [14/Dec/2026:03:14:40 +0400] \"POST /login HTTP/1.1\" 302 0 \"-\" \"python-requests/2.31\"\n"
               "198.51.100.23 - - [14/Dec/2026:04:01:10 +0400] \"GET /admin/../../etc/passwd HTTP/1.1\" 400 0 \"-\" \"curl/8.4\"\n"
               "198.51.100.23 - - [14/Dec/2026:04:01:12 +0400] \"GET /products?id=1' OR '1'='1 HTTP/1.1\" 500 0 \"-\" \"sqlmap/1.8\"",
          table=[["Nümunə", "Nə göstərir?", "İlk addım"], ["Bir IP-dən çoxlu POST /login 401, sonra 302", "Brute force / password spraying və ehtimal uğurlu giriş", "Hesabı bloklamaq, sessiyaları ləğv etmək, IP-ni bloklamaq"],
                 ["Qısa müddətdə yüzlərlə 404, ardıcıl yollar (/admin, /backup.zip)", "Directory brute force / skan", "IP-ni WAF-da bloklamaq, uğurlu (200) cavabları yoxlamaq"],
                 ["../, ' OR '1'='1, <script> URL-də", "Path traversal, SQLi, XSS cəhdi", "WAF loqu, 500/200 cavablarını yoxlamaq, server tərəfdə izləri axtarmaq"],
                 ["Skript User-Agent (python-requests, sqlmap, curl)", "Avtomatlaşdırılmış alət", "Konteksti yoxlamaq (icazəli test varmı?)"]],
          note="Status kodu hücumun nəticəsini göstərir: 401 — rədd edilib, 302 login-dən sonra — çox vaxt uğur, 500 — server xətası (exploit-in təsiri ola bilər), 200 — məlumat qaytarılıb.", kind="soc"),
    ],
    [
        Q("q1", "Bir IP-dən 300 ədəd POST /login 401, sonra bir 302. Bu nə deməkdir?", ["Normal istifadə", "Brute force, sonuncu cəhd ehtimal uğurlu olub", "Server nasazlığı", "DNS problemi"], 1, "302 login-dən sonra uğurlu girişi göstərə bilər."),
        Q("q2", "URL-də /admin/../../etc/passwd nə cəhdidir?", ["SQL injection", "Path traversal", "XSS", "Brute force"], 1, "../ ilə qovluqdan çıxma."),
        Q("q3", "Eyni session cookie iki fərqli ölkədən eyni vaxtda istifadə olunur. Ehtimal?", ["Normal roaming", "Session hijacking", "CDN", "NAT"], 1, "Oğurlanmış cookie."),
        Q("q4", "SSL stripping-ə qarşı ən effektiv tədbir?", ["Port 80-i açıq saxlamaq", "HSTS (preload) və hər yerdə HTTPS", "Güclü parol", "DNSSEC"], 1, "Brauzer HTTP-yə heç düşmür."),
    ],
    [PT("t5-clear", "HTTP-də məlumatın açıq getdiyini öz laboratoriyanda gör", "lim", [
        ("do", "Web-Server-də index.html-ə sadə forma əlavə edin (<form method=post><input name=user><input name=pass></form>)."),
        ("sim", "Simulation → filter HTTP. PC1 brauzerində səhifəni açın."),
        ("look", "Inbound PDU Details-də HTML məzmunu açıq görünür; HTTPS ilə müqayisə edin."),
    ], "HTTP-də məzmun açıqdır, HTTPS-də yox. Real kredensial daxil etməyin — yalnız test dəyərləri.",
        "PT-nin HTTP serveri POST formalarını tam emal etmir; məqsəd məzmunun açıq göründüyünü müşahidə etməkdir.")],
)

LESSONS = (HTTP, TLS, BROWSE, LABWEB, PROXY, WEBLOGS)

FAQ = (
    ("HTTPS saytda kilid var. Deməli sayt təhlükəsizdir?", "Kilid yalnız bağlantının şifrəli olduğunu və sertifikatın həmin domen üçün verildiyini göstərir. Fırıldaqçı sayt da pulsuz sertifikat ala bilər — domen adını diqqətlə oxuyun."),
    ("HTTP ilə HTTPS eyni serverdə eyni anda işləyə bilərmi?", "Bəli, fərqli portlarda (80 və 443). Real həyatda HTTP adətən yalnız 301 ilə HTTPS-ə yönləndirmə üçün saxlanılır, HSTS ilə brauzerə \"bu sayta yalnız HTTPS ilə gəl\" deyilir."),
    ("\"Your connection is not private\" nə deməkdir?", "Sertifikat yoxlaması uğursuz oldu: vaxtı bitib, başqa domen üçündür, self-signed və ya etibarsız CA. Ya server səhv konfiqurasiya edilib, ya da MITM var."),
    ("SNI nədir və SOC üçün niyə vacibdir?", "Server Name Indication — ClientHello-da açıq göndərilən domen adı. HTTPS şifrəli olsa da, proxy/IDS hansı sayta gedildiyini SNI-dən görür. Yeni ECH (Encrypted ClientHello) bunu da gizlədir."),
    ("TLS inspection nədir?", "Korporativ proxy öz CA-sı ilə HTTPS-i açıb yoxlayır və yenidən şifrələyir. Client-lərdə korporativ CA etibarlı olmalıdır. Məxfilik və hüquqi baxımdan siyasətlə tənzimlənir; bank/səhiyyə kateqoriyaları adətən istisnadır."),
    ("Web serverin logunda bütün IP-lər eynidir. Niyə?", "Server reverse proxy və ya load balancer arxasındadır. Real client IP X-Forwarded-For header-ində olur — log formatına əlavə edilməlidir."),
    ("Ən çox edilən səhvlər hansılardır?", "\"Kilid = təhlükəsiz sayt\" düşüncəsi; HTTP ilə HTTPS portlarını qarışdırmaq; serverdə yalnız HTTPS açıq olanda http:// ilə yoxlamaq; status kodlarının sinfini (4xx client, 5xx server) qarışdırmaq."),
)

CAPTURE = (
    P(1, "0.000", "192.168.10.25", "192.168.20.80", "TCP", 66, "50123 → 80 [SYN] Seq=0",
      ("TCP", ("Source port: 50123", "Destination port: 80", "Flags: SYN"))),
    P(2, "0.001", "192.168.20.80", "192.168.10.25", "TCP", 66, "80 → 50123 [SYN, ACK] Seq=0 Ack=1",
      ("TCP", ("Source port: 80", "Destination port: 50123", "Flags: SYN, ACK"))),
    P(3, "0.002", "192.168.10.25", "192.168.20.80", "TCP", 54, "50123 → 80 [ACK] Seq=1 Ack=1",
      ("TCP", ("Source port: 50123", "Destination port: 80", "Flags: ACK"))),
    P(4, "0.004", "192.168.10.25", "192.168.20.80", "HTTP", 410, "GET /index.html HTTP/1.1",
      ("TCP", ("Source port: 50123", "Destination port: 80")),
      ("HTTP", ("GET /index.html HTTP/1.1", "Host: intranet.netlab.local", "User-Agent: Mozilla/5.0"))),
    P(5, "0.009", "192.168.20.80", "192.168.10.25", "HTTP", 1250, "HTTP/1.1 200 OK (text/html)",
      ("TCP", ("Source port: 80", "Destination port: 50123")), ("HTTP", ("HTTP/1.1 200 OK", "Server: nginx", "Content-Type: text/html"))),
    P(6, "3.120", "192.168.10.25", "192.168.20.80", "HTTP", 512, "POST /login HTTP/1.1 (application/x-www-form-urlencoded)",
      ("TCP", ("Source port: 50131", "Destination port: 80")),
      ("HTTP", ("POST /login HTTP/1.1", "Host: intranet.netlab.local", "Content-Type: application/x-www-form-urlencoded", "Form item: \"user\" = \"test.user\"", "Form item: \"pass\" = \"LabOnly-123\""))),
    P(7, "3.130", "192.168.20.80", "192.168.10.25", "HTTP", 380, "HTTP/1.1 302 Found",
      ("HTTP", ("HTTP/1.1 302 Found", "Location: /portal/", "Set-Cookie: session=7c1e9a52f0; Path=/"))),
    P(8, "9.400", "192.168.10.25", "192.168.20.80", "TCP", 66, "50140 → 443 [SYN] Seq=0",
      ("TCP", ("Source port: 50140", "Destination port: 443", "Flags: SYN"))),
    P(9, "9.403", "192.168.10.25", "192.168.20.80", "TLSv1.3", 571, "Client Hello (SNI=intranet.netlab.local)",
      ("TCP", ("Source port: 50140", "Destination port: 443")),
      ("TLS", ("Handshake Type: Client Hello", "Version: TLS 1.3", "Server Name Indication: intranet.netlab.local", "Cipher Suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256"))),
    P(10, "9.408", "192.168.20.80", "192.168.10.25", "TLSv1.3", 1460, "Server Hello, Change Cipher Spec, Application Data",
      ("TLS", ("Handshake Type: Server Hello", "Version: TLS 1.3", "Cipher Suite: TLS_AES_128_GCM_SHA256", "Certificate: (encrypted in TLS 1.3)"))),
    P(11, "9.420", "192.168.10.25", "192.168.20.80", "TLSv1.3", 421, "Application Data",
      ("TLS", ("Content Type: Application Data (23)", "Encrypted Application Data: 3f9a1c… (oxunmur)"))),
)

LAB = (
    T("w1", "capture", "Capture-da HTTP cavabının (paket 5) status kodu nədir?", "Paket 5: HTTP/1.1 200 OK — səhifə uğurla qaytarıldı.", accept=("200", "200 ok"), hint="Filtr: http"),
    T("w2", "capture", "Paket 6 (POST /login) HTTP ilə göndərilib. Formada parol sahəsinin dəyəri nədir?", "HTTP açıq mətndir: Form item \"pass\" = \"LabOnly-123\" — dinləyən hər kəs görür. (Sintetik test dəyəri.)",
      accept=("labonly-123",), hint="Paket 6 → HTTP → Form item"),
    T("w3", "capture", "Login-dən sonra server hansı sessiya cookie-sini təyin edir?", "Paket 7: Set-Cookie: session=7c1e9a52f0 — HTTP-də bu da açıqdır, session hijacking riski.", accept=("7c1e9a52f0", "session=7c1e9a52f0"), hint="Paket 7 → HTTP"),
    T("w4", "capture", "HTTPS bağlantısında (paket 9) şifrələnməyə baxmayaraq hansı domen adı görünür?", "ClientHello-da SNI açıqdır: intranet.netlab.local.", accept=("intranet.netlab.local",), hint="Paket 9 → TLS → Server Name Indication"),
    T("w5", "capture", "Paket 11-də məzmunu oxumaq olurmu və niyə?", "TLS Application Data şifrəlidir — yalnız ölçü və vaxt görünür.",
      options=("Bəli, HTML açıqdır", "Xeyr — TLS Application Data şifrəlidir", "Bəli, çünki TLS 1.3 köhnədir", "Yalnız cookie görünür"), correct=1, hint="Paket 11 → TLS"),
    T("w6", "capture", "HTTPS bağlantısı hansı TLS versiyasını istifadə edir?", "ClientHello və ServerHello: TLS 1.3.", accept=("tls 1.3", "1.3", "tlsv1.3"), hint="Paket 9–10 → TLS → Version"),
    T("w7", "terminal", "Terminalda nmap 192.168.20.80 ilə intranet serverində hansı web portlarının açıq olduğunu tapın. HTTPS portu hansıdır?", "Açıq portlar 22, 80, 443; HTTPS — 443.",
      accept=("443",), hint="Terminal: nmap 192.168.20.80 (yalnız lab şəbəkəsi)"),
    T("w8", "evidence", "nslookup və ping işləyir, brauzer timeout verir. Simulation-da SYN-ə RST gəlir. Səbəb?", "RST — 80 portunda dinləyən xidmət yoxdur: HTTP Off və ya serverin firewall-u bloklayır.",
      options=("DNS qeydi yoxdur", "Web serverdə HTTP xidməti söndürülüb və ya port 80 bloklanıb", "Gateway səhvdir", "Kabel qırılıb"), correct=1,
      evidence="C:\\> nslookup www.netlab.local → Address: 10.10.10.3\nC:\\> ping www.netlab.local → Reply from 10.10.10.3: TTL=127\nBrowser: http://www.netlab.local → Request Timeout\n"
               "Simulation: PC1 → 10.10.10.3:80 [SYN]   10.10.10.3 → PC1 [RST, ACK]"),
    T("w9", "evidence", "Bu access logu nəyi göstərir?", "Bir xarici IP-dən skript User-Agent ilə çoxlu 401, sonra 302 — brute force və ehtimal uğurlu giriş.",
      options=("Normal istifadəçi səhvləri", "Brute force və ehtimal uğurlu giriş (302)", "Server nasazlığı", "Skan, amma uğursuz"), correct=1,
      evidence="203.0.113.45 - - [14/Dec/2026:03:12:01] \"POST /login HTTP/1.1\" 401 312 \"-\" \"python-requests/2.31\"\n(03:12–03:14 arası eyni IP-dən 286 ədəd 401)\n"
               "203.0.113.45 - - [14/Dec/2026:03:14:40] \"POST /login HTTP/1.1\" 302 0 \"-\" \"python-requests/2.31\"\n203.0.113.45 - - [14/Dec/2026:03:14:41] \"GET /portal/export?all=1 HTTP/1.1\" 200 4823112 \"-\" \"python-requests/2.31\""),
    T("w10", "evidence", "Hansı log sətri SQL injection cəhdidir?", "' OR '1'='1 — klassik SQLi nümunəsi; sqlmap User-Agent və 500 cavabı da bunu təsdiqləyir.",
      options=("GET /portal/ 200", "GET /admin/../../etc/passwd 400", "GET /products?id=1' OR '1'='1 500 (sqlmap)", "POST /login 401"), correct=2,
      evidence="10.20.5.31 \"GET /portal/ HTTP/1.1\" 200 \"Mozilla/5.0\"\n198.51.100.23 \"GET /admin/../../etc/passwd HTTP/1.1\" 400 \"curl/8.4\"\n198.51.100.23 \"GET /products?id=1' OR '1'='1 HTTP/1.1\" 500 \"sqlmap/1.8\"\n203.0.113.45 \"POST /login HTTP/1.1\" 401 \"python-requests/2.31\""),
    T("w11", "evidence", "Web serverin logunda bütün sorğular 10.0.0.5-dən gəlir. Hücumçunun real IP-sini haradan tapırsınız?", "10.0.0.5 load balancer-dir; real client IP X-Forwarded-For sahəsindədir: 198.51.100.23.",
      options=("10.0.0.5 hücumçudur", "X-Forwarded-For sahəsindən: 198.51.100.23", "User-Agent-dən", "Tapmaq mümkün deyil"), correct=1,
      evidence="10.0.0.5 - - [14/Dec/2026:04:01:12] \"GET /products?id=1' OR '1'='1 HTTP/1.1\" 500 0 \"-\" \"sqlmap/1.8\" xff=\"198.51.100.23\"\n10.0.0.5 - - [14/Dec/2026:04:01:15] \"GET /products?id=2 HTTP/1.1\" 200 2210 \"-\" \"Mozilla/5.0\" xff=\"10.20.5.31\"\n\nAsset: 10.0.0.5 = LB-WEB-01 (reverse proxy/load balancer)"),
    T("w12", "evidence", "Brauzer \"not private\" xəbərdarlığı verir; sertifikatın Issuer-i \"Self-signed\", SAN onlinebank.example. Ən düzgün qərar?", "Rəsmi bank saytı public CA sertifikatı istifadə edir. Self-signed — MITM və ya saxta sayt; xəbərdarlığı keçmək olmaz, SOC-a bildirilməlidir.",
      options=("Xəbərdarlığı keçib davam etmək", "Davam etməmək və SOC-a bildirmək — MITM/saxta sayt əlaməti", "Brauzeri yeniləmək", "Kilidə baxıb davam etmək"), correct=1,
      evidence="Certificate:\n  Subject: CN=onlinebank.example\n  Issuer:  CN=onlinebank.example (Self-signed)\n  Valid:   2026-12-14 to 2027-12-14\nNetwork: ictimai Wi-Fi \"Cafe-Free\""),
)

SOC = Soc(
    "Gecə portal girişi və böyük ixrac",
    "Səhər WAF-dan alert: \"Portalda gecə çoxlu uğursuz login, sonra böyük cavab ölçüsü\". Portal reverse proxy (LB-WEB-01) arxasındadır. Access log, WAF və auth loglarına baxın: nə baş verib, hansı hesab, hansı IP, nə qədər məlumat çıxıb?",
    (
        ("Web access log — PORTAL-01 (LB arxasında, sintetik)",
         "10.0.0.5 [14/Dec/2026:03:12:01] \"POST /login HTTP/1.1\" 401 312 ua=\"python-requests/2.31\" xff=\"203.0.113.45\"\n"
         "... (03:12:01–03:14:39 arası eyni xff ilə 286 sorğu, hamısı 401; user sahəsi növbə ilə: admin, test, a.mammadov, hr.portal, ...)\n"
         "10.0.0.5 [14/Dec/2026:03:14:40] \"POST /login HTTP/1.1\" 302 0 ua=\"python-requests/2.31\" xff=\"203.0.113.45\"\n"
         "10.0.0.5 [14/Dec/2026:03:14:41] \"GET /portal/export?all=1 HTTP/1.1\" 200 4823112 ua=\"python-requests/2.31\" xff=\"203.0.113.45\""),
        ("Portal auth log (sintetik)",
         "03:14:40 LOGIN_SUCCESS user=hr.portal src=203.0.113.45 mfa=not_enrolled\n03:14:41 EXPORT user=hr.portal records=1842 table=employees"),
        ("WAF (sintetik)", "03:13:05 ALERT rule=BRUTE_FORCE_LOGIN src=203.0.113.45 action=log_only (mode: detection)"),
        ("TI və asset (sintetik)", "203.0.113.45 — hosting provayderi, son 7 gündə 14 şirkətdə login brute force ilə qeyd olunub\nLB-WEB-01 = 10.0.0.5 (reverse proxy)\nhr.portal — HR şöbəsinin paylaşılan hesabı"),
    ),
    (
        T("q1", "evidence", "Hücumçunun real IP ünvanı nədir?", "10.0.0.5 load balancer-dir; real IP X-Forwarded-For-dadır: 203.0.113.45.", accept=("203.0.113.45",)),
        T("q2", "evidence", "Hücumun növü nədir?", "Bir IP-dən 286 uğursuz login, istifadəçi adları növbə ilə dəyişir, skript User-Agent — brute force / password spraying.",
          options=("DDoS", "Brute force / password spraying", "SQL injection", "XSS"), correct=1),
        T("q3", "evidence", "Hansı hesab ələ keçirilib?", "03:14:40 LOGIN_SUCCESS user=hr.portal (MFA yoxdur).", accept=("hr.portal",)),
        T("q4", "evidence", "Niyə WAF hücumu dayandırmayıb?", "WAF qaydası işləyib, amma rejim \"detection\" (log_only) idi — bloklamırdı.",
          options=("WAF xarab idi", "WAF detection (log_only) rejimində idi — yalnız loglayıb, bloklamayıb", "Hücum HTTPS ilə idi", "IP daxili idi"), correct=1),
        T("q5", "evidence", "İlk düzgün addımlar?", "Hesabı bloklamaq və sessiyaları ləğv etmək, IP-ni bloklamaq, sızan məlumatın həcmini qiymətləndirmək, MFA və WAF bloklama rejimi, eskalasiya (personal məlumat sızması).",
          options=("Yalnız IP-ni bloklamaq", "hr.portal-ı bloklamaq və sessiyalarını ləğv etmək, 203.0.113.45-i WAF/firewall-da bloklamaq, ixrac olunan 1842 qeydi qiymətləndirmək, MFA tətbiq etmək, WAF-ı blok rejiminə keçirmək, data breach kimi eskalasiya",
                   "Portalı söndürmək və heç kimə deməmək", "İstifadəçilərə parolu dəyişməyi tövsiyə etmək"), correct=1),
    ),
    "Zaman xətti (brute force başlanğıcı → uğurlu giriş → ixrac), real mənbə IP-si və onu necə tapdığınız, ələ keçirilən hesab, sızan məlumat, nəzarətlərin niyə işləmədiyi və 4–5 ilk addımı yazın.",
    "03:12–03:14 arası 203.0.113.45 (TI-də brute force ilə tanınan hosting IP-si) portala 286 login cəhdi edib — hamısı 401, istifadəçi adları növbə ilə dəyişir, User-Agent python-requests: password spraying. Web logunda mənbə 10.0.0.5 görünür, çünki portal LB-WEB-01 arxasındadır; real IP X-Forwarded-For-dan tapıldı.\n"
    "03:14:40-da hr.portal hesabı ilə uğurlu giriş (302, MFA yoxdur), 1 saniyə sonra /portal/export?all=1 — 4.8 MB, 1842 işçi qeydi ixrac olunub. Bu, personal məlumat sızmasıdır.\n"
    "Nəzarətlər: WAF qaydası işləyib, amma detection (log_only) rejimində olduğu üçün bloklamayıb; paylaşılan hesabda MFA yoxdur.\n"
    "Addımlar: 1) hr.portal-ı bloklamaq, sessiyalarını ləğv etmək, parolu sıfırlamaq; 2) 203.0.113.45-i WAF/firewall-da bloklamaq və IOC kimi əlavə etmək; 3) ixrac olunan məlumatın həcmini və növünü qiymətləndirib hüquq/DPO ilə data breach prosedurunu başlatmaq; "
    "4) WAF-ı login qaydası üçün blok rejiminə, rate limit; paylaşılan hesabları ləğv edib MFA tətbiq etmək; 5) eyni IP-dən digər sistemlərə cəhdləri yoxlamaq və Tier 2-yə eskalasiya.",
    ("Real IP X-Forwarded-For-dan: 203.0.113.45", "Password spraying → hr.portal uğurlu (MFA yoxdur)", "1842 qeyd ixrac — data breach", "WAF log_only idi; hesabı blokla, IP blokla, MFA, eskalasiya"),
)

MODULE = TrackModule(
    key="web-tls", num=11, category="services", title="HTTP, HTTPS, TLS & Proxy", title_az="HTTP, HTTPS, TLS və Proxy", icon="🔒",
    summary="HTTP sorğu/cavab, metodlar və status kodları, HTTPS və TLS handshake, sertifikatlar və SNI, brauzerdə saytın açılma ardıcıllığı, web server laboratoriyası, "
            "forward/reverse proxy, load balancer və WAF, SSL stripping, session hijacking və web loglarının analizi.",
    lessons=LESSONS, faq=FAQ, lab=LAB, capture=CAPTURE,
    real_tools=(("Brauzer", "F12 → Network", "Sorğular, status kodları, header-lər"), ("Windows/Linux", "curl -I https://example.com", "Yalnız cavab header-ləri"),
                ("Linux", "openssl s_client -connect example.com:443 -servername example.com", "TLS versiyası və sertifikat zənciri"),
                ("Wireshark", "http || tls.handshake", "HTTP məzmunu və TLS handshake"), ("Zeek", "http.log, ssl.log", "URL, status, SNI, sertifikat")),
    soc=SOC, platform=(("Log Explorer — proxy və web logları", "/logs"), ("Ssenari SCN-07 — Suspicious Web Activity", "/learning/scenarios/SCN-07")),
)
