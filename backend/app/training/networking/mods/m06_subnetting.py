"""Module 6: Subnetting and VLSM (from the artifact topic 3, sub-topics 6-11 and its VLSM note, the v1 routing module's
subnet lesson, and new material: binary, wildcard, VLSM planning, subnetting in SOC work).
All addresses are private or documentation ranges; logs are synthetic lab data."""
from __future__ import annotations

from app.training.networking.mods._h import L, PT, Q, S, T
from app.training.networking.track import Soc, TrackModule

BINARY = L(
    "binary", "İkilik say sistemi — subnetting-in əlifbası",
    "Bir oktet 8 bitdir, bitlərin \"çəkisi\" soldan sağa 128, 64, 32, 16, 8, 4, 2, 1-dir. Subnetting bu cədvəllə toplama və çıxmadan ibarətdir.",
    [
        S("Niyə ikilik?",
          "Kompüter IP ünvanını 32 bitlik ədəd kimi saxlayır. Biz onu oxumaq üçün 4 oktetə bölüb onluq sistemdə yazırıq (192.168.1.10). Mask da 32 bitdir: 1-lər şəbəkə, 0-lar host hissəsini göstərir. "
          "Subnetting-i \"əzbərləmək\" əvəzinə başa düşmək üçün bir okteti ikilik sistemə çevirməyi bacarmaq kifayətdir.",
          "Hər bit bir işıq açarıdır: yanıqdırsa (1) çəkisini toplayırsınız, sönükdürsə (0) — yox.",
          "Liftdəki düymələrə bənzəyir: 128, 64, 32 … 1 düymələrindən hansıları basdığınızı toplasanız, ədədi alırsınız. 192 = 128 + 64.",
          table=[["Bit", "8-ci", "7-ci", "6-cı", "5-ci", "4-cü", "3-cü", "2-ci", "1-ci"],
                 ["Çəki", "128", "64", "32", "16", "8", "4", "2", "1"],
                 ["192", "1", "1", "0", "0", "0", "0", "0", "0"],
                 ["168", "1", "0", "1", "0", "1", "0", "0", "0"],
                 ["77", "0", "1", "0", "0", "1", "1", "0", "1"]]),
        S("Onluqdan ikiliyə çevirmə",
          "Ədədi soldan başlayaraq çəkilərlə müqayisə edin: çəki ədədə sığırsa 1 yazın və çıxın, sığmırsa 0 yazın.\n"
          "• 77: 128 sığmır → 0; 64 sığır → 1 (qalır 13); 32 → 0; 16 → 0; 8 → 1 (qalır 5); 4 → 1 (qalır 1); 2 → 0; 1 → 1. Nəticə: 01001101.\n"
          "• 200: 128 → 1 (72); 64 → 1 (8); 32 → 0; 16 → 0; 8 → 1 (0); qalanlar 0. Nəticə: 11001000.",
          code="77  = 0 1 0 0 1 1 0 1  (64 + 8 + 4 + 1)\n200 = 1 1 0 0 1 0 0 0  (128 + 64 + 8)"),
        S("Mask oktetinin 9 mümkün dəyəri",
          "Mask-da 1-lər həmişə soldan ardıcıl gəlir. Buna görə bir mask okteti yalnız 9 dəyər ala bilər. Bunları əzbər bilmək hesablamanı çox sürətləndirir.",
          table=[["1-lərin sayı", "İkilik", "Onluq"],
                 ["0", "00000000", "0"], ["1", "10000000", "128"], ["2", "11000000", "192"], ["3", "11100000", "224"],
                 ["4", "11110000", "240"], ["5", "11111000", "248"], ["6", "11111100", "252"], ["7", "11111110", "254"], ["8", "11111111", "255"]],
          note="255.255.255.100 kimi mask ola bilməz: 100 = 01100100, 1-lər ardıcıl deyil. Belə mask görsəniz — konfiqurasiya səhvidir.", kind="warn"),
    ],
    [
        Q("q1", "192 ədədinin ikilik yazılışı hansıdır?", ["11000000", "10100000", "11100000", "10000001"], 0, "192 = 128 + 64 → ilk iki bit 1, qalanları 0."),
        Q("q2", "01001101 onluqda neçədir?", ["75", "77", "79", "141"], 1, "64 + 8 + 4 + 1 = 77."),
        Q("q3", "Hansı dəyər mask okteti ola bilməz?", ["224", "248", "100", "254"], 2, "100 = 01100100 — 1-lər ardıcıl deyil, ona görə mask oktetinin 9 mümkün dəyərindən biri deyil."),
    ],
)

MASK_CIDR = L(
    "mask-cidr", "Subnet mask və CIDR yazılışı",
    "Subnet mask IP-nin hansı bitlərinin şəbəkə (1), hansılarının host (0) olduğunu göstərir. CIDR yazılışı mask-dakı 1-lərin sayıdır: 255.255.255.0 = /24.",
    [
        S("Subnetting nədir və niyə lazımdır?",
          "Subnetting — bir böyük şəbəkəni kiçik hissələrə (subnet-lərə) bölmək. Host bitlərindən bir neçəsini \"borc alıb\" şəbəkə hissəsinə veririk: host biti azaldıqca subnet sayı artır, hər subnet-dəki host sayı azalır.\n"
          "Niyə bölürük:\n"
          "• Broadcast-ları kiçik domain-lərdə saxlamaq (performans).\n"
          "• Şöbələri bir-birindən ayırmaq və aralarına router/firewall qaydası qoymaq (təhlükəsizlik, seqmentasiya).\n"
          "• Ünvanları israf etməmək (iki router arasında 254 ünvanlıq /24 əvəzinə 2 ünvanlıq /30).\n"
          "• İdarəetmə: \"10.20.5.0/24 — mühasibatlıqdır\" kimi aydın plan.",
          "Böyük bir mərtəbəni otaqlara bölmək kimidir: hər otağın öz qapısı (gateway) olur, səs (broadcast) otaqdan çıxmır.",
          "Universitet bütün binalarını bir /16-da saxlasa, hər ARP sorğusu minlərlə kompüterə çatar. Hər binaya ayrı /24 verəndə hər bina öz broadcast-ını eşidir."),
        S("Mask və CIDR",
          "Mask-da 1-lər şəbəkə, 0-lar host bitləridir. CIDR (Classless Inter-Domain Routing) yazılışı 1-lərin sayını slash ilə göstərir.\n"
          "• 255.0.0.0 = /8, 255.255.0.0 = /16, 255.255.255.0 = /24.\n"
          "• 255.255.255.192 = 11111111.11111111.11111111.11000000 → 24 + 2 = /26.\n"
          "CIDR \"classful\" bölgüsünü (A/B/C) əvəz etdi: prefiks istənilən uzunluqda ola bilər.",
          code="/26  = 11111111.11111111.11111111.11000000 = 255.255.255.192\n       |------- şəbəkə (26 bit) -------||host|"),
        S("Wildcard mask",
          "Wildcard mask mask-ın tərsidir (0 ↔ 1): 255.255.255.255-dən mask-ı çıxın. /26 → 0.0.0.63. Cisco ACL və OSPF əmrlərində istifadə olunur: access-list 10 permit 192.168.10.64 0.0.0.63. "
          "SOC-da firewall/ACL qaydalarını oxuyanda wildcard-ı mask ilə qarışdırmaq ciddi səhvdir.",
          table=[["CIDR", "Mask", "Wildcard"], ["/24", "255.255.255.0", "0.0.0.255"], ["/26", "255.255.255.192", "0.0.0.63"],
                 ["/27", "255.255.255.224", "0.0.0.31"], ["/30", "255.255.255.252", "0.0.0.3"]],
          note="ACL-də 192.168.10.0 0.0.0.255 \"192.168.10.0/24-ün hamısı\" deməkdir; 192.168.10.0 255.255.255.0 yazsanız tam başqa (yanlış) uyğunluq alınır.", kind="warn"),
    ],
    [
        Q("q1", "255.255.255.224 CIDR yazılışında neçədir?", ["/26", "/27", "/28", "/29"], 1, "224 = 11100000 → 24 + 3 = 27."),
        Q("q2", "/26 üçün wildcard mask hansıdır?", ["0.0.0.192", "0.0.0.63", "0.0.0.64", "255.255.255.63"], 1, "255 − 192 = 63 → 0.0.0.63."),
        Q("q3", "Subnetting-in əsas faydası hansıdır?", ["Kabel uzunluğunu artırır", "Broadcast domain-ləri kiçildir və şöbələri ayırmağa imkan verir", "MAC ünvanlarını dəyişir", "DNS-i sürətləndirir"], 1, "Kiçik subnet-lər daha az broadcast deməkdir və aralarına router/firewall qaydası qoymaq olur."),
    ],
    [PT("t3-f", "PT-də mask-ın avtomatik hesablanmasını yoxla", "lim", [
        ("do", "Yeni PC → IP Configuration → IP 192.168.20.70, Mask 255.255.255.192 yazın."),
        ("do", "İndi IP xanasına 192.168.20.64 (network ünvanı) yazmağa çalışın."),
        ("look", "PT adətən xəbərdarlıq pəncərəsi göstərir (mətn versiyaya görə fərqlidir) — network ünvanı hosta verilə bilməz. 192.168.20.127 (broadcast) üçün də yoxlayın. Xəbərdarlıq çıxmasa belə, bu ünvanlar hostlar üçün yanlışdır."),
    ], "/26-da .64 network, .127 broadcast, .65–.126 host aralığıdır — PT bunu təsdiqləyir.",
        "PT subnet hesablamır — o yalnız yazdığınız mask-ı qəbul edir və səhv olanda xəbərdarlıq verir. Hesablamanı özünüz edirsiniz, PT ilə yoxlayırsınız.")],
)

FOUR = L(
    "four-addresses", "Network, broadcast, host aralığı və blok ölçüsü",
    "Hər subnet-də ilk ünvan network, son ünvan broadcast-dır; arasındakılar hostlardır. Host sayı = 2ʰ − 2. Blok ölçüsü = 256 − maraqlı oktetdəki mask.",
    [
        S("Dörd anlayış",
          "• Network Address (şəbəkə ünvanı) — host bitlərinin hamısı 0. Şəbəkənin \"adıdır\", host-a verilmir.\n"
          "• Broadcast Address — host bitlərinin hamısı 1. Şəbəkədəki hamıya göndərmə üçündür, host-a verilmir.\n"
          "• Host Range (istifadəyə yararlı aralıq) — network+1 … broadcast−1.\n"
          "• Host sayı = 2ʰ − 2 (h = host bitlərinin sayı; −2 = network və broadcast).",
          "Network ünvanı küçənin adı, broadcast — küçəyə ucadan elan, aradakılar isə evlərdir.",
          "192.168.1.0/24: küçənin adı 192.168.1.0, elan 192.168.1.255, evlər .1–.254."),
        S("Yaddaş cədvəli /24 – /30",
          "Bu cədvəli bilmək subnetting suallarının 90%-ni həll edir.",
          table=[["CIDR", "Subnet Mask", "Son oktet (binary)", "Blok ölçüsü", "Host sayı", "/24-dən neçə subnet?"],
                 ["/24", "255.255.255.0", "00000000", "256", "254", "1"],
                 ["/25", "255.255.255.128", "10000000", "128", "126", "2"],
                 ["/26", "255.255.255.192", "11000000", "64", "62", "4"],
                 ["/27", "255.255.255.224", "11100000", "32", "30", "8"],
                 ["/28", "255.255.255.240", "11110000", "16", "14", "16"],
                 ["/29", "255.255.255.248", "11111000", "8", "6", "32"],
                 ["/30", "255.255.255.252", "11111100", "4", "2", "64"]]),
        S("\"Magic number\" (blok ölçüsü) üsulu",
          "Mask-ın \"maraqlı\" oktetini (255 olmayan ilk oktet) 256-dan çıxın: 256 − 192 = 64. Deməli subnet-lər 64-dən bir başlayır: .0, .64, .128, .192. "
          "Hər subnet-in broadcast-ı növbəti subnet-in network ünvanından 1 əvvəldir.",
          "Blok ölçüsü addımın uzunluğudur: 0-dan başlayıb həmin addımla irəliləyirsiniz.",
          "/26 → 64 addım: 0, 64, 128, 192. 192.168.20.100 harada? 64 ilə 128 arasında → network .64, broadcast .127."),
        S("Daha böyük şəbəkələr: /16 – /23",
          "Maraqlı oktet 3-cü oktet olanda eyni üsul işləyir, sadəcə blok 3-cü oktetdə sayılır.\n"
          "• 172.16.0.0/20 → mask 255.255.240.0, blok 256 − 240 = 16 (3-cü oktetdə). Subnet-lər: 172.16.0.0, 172.16.16.0, 172.16.32.0 …\n"
          "• Host sayı: 32 − 20 = 12 host biti → 2¹² − 2 = 4094.\n"
          "• 172.16.37.5/20 → 3-cü oktet 37, 32 ≤ 37 < 48 → network 172.16.32.0, broadcast 172.16.47.255.",
          note="/23 (255.255.254.0) iki /24-ü birləşdirir: 10.0.4.0/23 = 10.0.4.0 – 10.0.5.255, 510 host. Ofislərdə tez-tez rast gəlinir.", kind="tip"),
    ],
    [
        Q("q1", "/28 subnet-də neçə istifadə edilə bilən host var?", ["16", "14", "30", "12"], 1, "32 − 28 = 4 host biti → 2⁴ − 2 = 14."),
        Q("q2", "/26 üçün blok ölçüsü neçədir?", ["32", "64", "128", "192"], 1, "256 − 192 = 64."),
        Q("q3", "172.16.0.0/27 şəbəkəsində neçə istifadə edilə bilən host var?", ["14", "30", "62", "32"], 1, "5 host biti → 2⁵ − 2 = 30. (V1 sualı: /27 → 30 host.)"),
        Q("q4", "172.16.37.5/20 hansı şəbəkəyə aiddir?", ["172.16.37.0", "172.16.32.0", "172.16.0.0", "172.16.36.0"], 1, "Blok 3-cü oktetdə 16: 32 ≤ 37 < 48 → 172.16.32.0/20."),
    ],
)

EX24 = L(
    "ex-24", "Nümunə 1: 192.168.1.0/24",
    "/24 → mask 255.255.255.0, network .0, broadcast .255, hostlar .1–.254 (254 host). Bölmə yoxdur — bu \"baza\" haldır.",
    [
        S("Addım-addım",
          "1. Mask: /24 = 255.255.255.0 → 24 bit şəbəkə, 8 bit host.\n"
          "2. Host sayı: 2⁸ − 2 = 254.\n"
          "3. Network: 192.168.1.0; Broadcast: 192.168.1.255.\n"
          "4. Host aralığı: 192.168.1.1 – 192.168.1.254.\n"
          "5. Gateway üçün adətən 192.168.1.1.",
          "Bir böyük otaq: 254 stul, giriş qapısı (gateway) .1-də.",
          "Ev routerlərinin çoxu məhz 192.168.1.0/24 və ya 192.168.0.0/24 istifadə edir."),
        S("Tez yoxlama",
          "192.168.1.10 və 192.168.1.200 eyni /24-dədir → router lazım deyil. 192.168.1.10 və 192.168.2.10 → fərqli şəbəkələr → router lazımdır."),
    ],
    [
        Q("q1", "192.168.1.0/24-də broadcast ünvanı hansıdır?", ["192.168.1.0", "192.168.1.254", "192.168.1.255", "192.168.255.255"], 2, "Host bitlərinin hamısı 1 → .255."),
        Q("q2", "192.168.1.10/24 və 192.168.1.200/24 arasında ping üçün router lazımdırmı?", ["Bəli", "Xeyr, eyni şəbəkədədirlər", "Yalnız DNS lazımdır", "Yalnız broadcast keçər"], 1, "Hər ikisi 192.168.1.0/24-dədir."),
    ],
    [PT("t3-g", "/24-ün sərhədlərini PT-də yoxla", "ok", [
        ("do", "SW1-ə iki PC qoşun: 192.168.1.1 (bu ünvan R1-dədir!) və 192.168.1.254."),
        ("look", "192.168.1.1 yazdığınız PC-də (və R1-də) IP conflict xəbərdarlığı çıxa bilər — bir ünvan bir cihaza verilir. PC-ni 192.168.1.2 edin."),
        ("cmd", "PC (.254) > Command Prompt: ping 192.168.1.2"),
    ], "Hər iki ucdakı host ünvanı eyni şəbəkədə işləyir.")],
)

EX25 = L(
    "ex-25", "Nümunə 2: 192.168.10.0/24 → iki /25",
    "/25 → mask 255.255.255.128, blok 128: Subnet A .0–.127 (hostlar .1–.126), Subnet B .128–.255 (hostlar .129–.254).",
    [
        S("Tələb: iki şöbə, hər birində 100-ə qədər cihaz",
          "1. 100 host üçün lazım olan host bitləri: 2⁷ − 2 = 126 ≥ 100 → 7 host biti → prefiks 32 − 7 = /25.\n"
          "2. Mask: 255.255.255.128. Blok: 256 − 128 = 128.\n"
          "3. Subnet-lər aşağıdakı cədvəldədir.\n"
          "Binary yoxlama (son oktet): .128 = 1|0000000 — ilk bit şəbəkə hissəsinə keçdi, ona görə iki subnet yarandı.",
          table=[["Subnet", "Network", "Host aralığı", "Broadcast", "Gateway (təklif)"],
                 ["A", "192.168.10.0/25", ".1 – .126", "192.168.10.127", "192.168.10.1"],
                 ["B", "192.168.10.128/25", ".129 – .254", "192.168.10.255", "192.168.10.129"]]),
        S("İki /25 router olmadan danışmır",
          "PCA 192.168.10.10/25 PCB 192.168.10.140/25-ə ping edəndə: .140 PCA-nın /25-ində deyil (.0–.127) → paket gateway-ə gedir. Router Subnet A-dan Subnet B-yə ötürür. "
          "Eyni /24-dən olsalar da, mask /25 olduğu üçün artıq fərqli şəbəkələrdir.",
          "Bir otağı arakəsmə ilə ikiyə böldünüz: indi qonşu yarıya keçmək üçün qapıdan (router) keçmək lazımdır."),
    ],
    [
        Q("q1", "100 host üçün ən qənaətli prefiks hansıdır?", ["/24", "/25", "/26", "/27"], 1, "/26 cəmi 62 host verir — çatmır; /25 126 host verir."),
        Q("q2", "192.168.10.128/25 subnet-inin broadcast ünvanı hansıdır?", ["192.168.10.127", "192.168.10.254", "192.168.10.255", "192.168.10.129"], 2, "128 + 128 − 1 = 255."),
    ],
    [PT("t3-h", "192.168.10.0/24-ü router üzərində iki /25-ə böl", "ok", [
        ("cmd", "R1(config)# interface g0/0"),
        ("cmd", "R1(config-if)# ip address 192.168.10.1 255.255.255.128"),
        ("cmd", "R1(config)# interface g0/1"),
        ("cmd", "R1(config-if)# ip address 192.168.10.129 255.255.255.128"),
        ("do", "PC1: 192.168.10.10 / 255.255.255.128 / GW 192.168.10.1. PC2: 192.168.10.140 / 255.255.255.128 / GW 192.168.10.129."),
        ("cmd", "PC1 > Command Prompt: ping 192.168.10.140"),
        ("cmd", "R1# show ip route"),
    ], "Ping uğurludur. Routing table-da C 192.168.10.0/25 və C 192.168.10.128/25 — eyni /24 iki subnetə bölündü.")],
)

EX26 = L(
    "ex-26", "Nümunə 3: 192.168.20.0/24 → dörd /26",
    "/26 → mask 255.255.255.192, blok 64: .0, .64, .128, .192 — 4 subnet, hər birində 62 host.",
    [
        S("Tələb: 4 şöbə, hər birində 50-yə qədər cihaz",
          "1. 50 host: 2⁶ − 2 = 62 ≥ 50 → 6 host biti → /26, mask 255.255.255.192.\n"
          "2. Blok: 256 − 192 = 64.",
          table=[["Subnet", "Network", "Host aralığı", "Broadcast"],
                 ["1", "192.168.20.0/26", ".1 – .62", ".63"],
                 ["2", "192.168.20.64/26", ".65 – .126", ".127"],
                 ["3", "192.168.20.128/26", ".129 – .190", ".191"],
                 ["4", "192.168.20.192/26", ".193 – .254", ".255"]]),
        S("Tipik səhv: host başqa subnet-ə düşür",
          "PC2-yə 192.168.20.200/26 verib gateway-i .129 saxlasanız: .200 4-cü subnet-dədir (.192/26), gateway isə 3-cüdə. PC2 öz gateway-ini \"başqa şəbəkədə\" görür və heç yerə çıxa bilmir.",
          note="Helpdesk-də \"İnternet yoxdur, amma IP var\" şikayətlərinin bir hissəsi məhz IP/mask/gateway uyğunsuzluğudur. ipconfig çıxışında üçünü birlikdə yoxlayın.", kind="warn"),
    ],
    [
        Q("q1", "192.168.20.0/24 /26-ya bölünəndə 3-cü subnet-in network ünvanı hansıdır?", ["192.168.20.64", "192.168.20.128", "192.168.20.192", "192.168.20.96"], 1, "0, 64, 128, 192 — üçüncüsü .128."),
        Q("q2", "192.168.10.130/26 hansı şəbəkəyə aiddir?", ["192.168.10.0", "192.168.10.64", "192.168.10.128", "192.168.10.192"], 2, "128 ≤ 130 < 192 → 192.168.10.128/26. (V1 sualı.)"),
        Q("q3", "PC 192.168.20.200/26, gateway 192.168.20.129. Problem nədir?", ["Problem yoxdur", "Gateway host ilə eyni subnet-də deyil", "Mask çox böyükdür", "Broadcast ünvanıdır"], 1, ".200 → .192/26 subnet-i; .129 → .128/26 subnet-i. Gateway eyni subnet-də olmalıdır."),
    ],
    [PT("t3-i", "2-ci və 3-cü /26 subnetləri router ilə qur", "ok", [
        ("cmd", "R1(config-if)# ip address 192.168.20.65 255.255.255.192"),
        ("do", "Yuxarıdakını g0/0 üçün yazın; g0/1 üçün 192.168.20.129 255.255.255.192."),
        ("do", "PC1: 192.168.20.70/26 GW .65; PC2: 192.168.20.150/26 GW .129. Ping edin."),
        ("check", "PC2-nin IP-sini 192.168.20.200 edin (gateway .129 qalır) — və PT-nin xəbərdarlığına baxın."),
    ], ".200 4-cü subnetdədir (.192/26), gateway isə 3-cüdə. PT versiyasından asılı olaraq xəbərdarlıq çıxa bilər; çıxmasa da, PC2 → PC1 ping uğursuz olacaq. Sonra .150-yə qaytarın.")],
)

HOST_TO_NET = L(
    "host-to-net", "Nümunə 4: host-dan şəbəkəni tapmaq (10.1.1.77/27)",
    "Blok ölçüsünü tap (/27 → 32), hostun son oktetini blokun aşağı qatına yuvarlaqla: .77 → .64 network, broadcast .95.",
    [
        S("Sual: 10.1.1.77/27",
          "Onun network, broadcast və host aralığı nədir? 10.1.1.97 ilə eyni şəbəkədədirmi?\n"
          "1. /27 → mask 255.255.255.224, blok 256 − 224 = 32. Subnet-lər: .0, .32, .64, .96, .128, .160, .192, .224.\n"
          "2. 77 hansı blokdadır? 64 ≤ 77 < 96 → network 10.1.1.64.\n"
          "3. Broadcast: 96 − 1 = 10.1.1.95.\n"
          "4. Host aralığı: 10.1.1.65 – 10.1.1.94 (30 host).\n"
          "5. Binary ilə AND yoxlaması: 77 = 01001101, mask 224 = 11100000 → AND = 01000000 = 64 ✓.\n"
          "6. 10.1.1.97 → 96 ≤ 97 < 128 → network 10.1.1.96 → fərqli şəbəkədir; aralarında router (gateway) lazımdır.",
          "Ev nömrəsini bilib hansı məhəllədə olduğunu tapmaq kimidir: məhəllələr 32 evdən bir başlayır.",
          "SIEM-də 10.1.1.77-dən şübhəli trafik var və şəbəkə planında \"10.1.1.64/27 — Kassa terminalları\" yazılıb. Hesablama sizə cihazın kassa seqmentində olduğunu deyir.",
          code="  77 = 0100 1101\n 224 = 1110 0000\n AND = 0100 0000 = 64  → network 10.1.1.64"),
        S("AND əməliyyatı — kompüter bunu necə edir?",
          "AND qaydası: 1 AND 1 = 1, qalan bütün hallarda 0. Kompüter öz IP-sini və hədəf IP-ni öz mask-ı ilə AND edir. Nəticələr eynidirsə, hədəf lokaldır (birbaşa ARP), fərqlidirsə — paketi default gateway-ə verir. "
          "Bu qərar 7-ci modulda (Router və Default Gateway) ətraflı izah olunur."),
    ],
    [
        Q("q1", "10.1.1.77/27 üçün broadcast ünvanı hansıdır?", ["10.1.1.63", "10.1.1.95", "10.1.1.127", "10.1.1.79"], 1, "Network .64, blok 32 → növbəti .96 → broadcast .95."),
        Q("q2", "10.1.1.77/27 və 10.1.1.97/27 eyni şəbəkədədirmi?", ["Bəli", "Xeyr: .64/27 və .96/27", "Yalnız gateway olsa", "Bəli, çünki ilk üç oktet eynidir"], 1, "97 ≥ 96 olduğu üçün 10.1.1.96/27-yə düşür."),
        Q("q3", "192.168.10.77/26 üçün network ünvanı hansıdır?", ["192.168.10.0", "192.168.10.64", "192.168.10.77", "192.168.10.128"], 1, "Blok 64: 64 ≤ 77 < 128."),
    ],
    [PT("t3-j", "Hesabladığını router ilə sübut et", "ok", [
        ("cmd", "R1(config-if)# ip address 10.1.1.77 255.255.255.224"),
        ("do", "Bunu g0/0-a yazın və no shutdown edin (LAN-a qoşulu olsun)."),
        ("cmd", "R1# show ip route"),
        ("look", "Router özü hesablayır: C 10.1.1.64/27 is directly connected — sizin cavabınızla eynidir."),
    ], "Router-in göstərdiyi network ünvanı ilə öz hesablamanızı müqayisə etdiniz. Sonda əvvəlki IP-ni qaytarın.")],
)

P2P = L(
    "p2p-30", "/30 və /31 — iki router arasındakı link",
    "/30 → blok 4, cəmi 2 host — iki router arasındakı point-to-point link üçün idealdır: 10.0.0.0/30 → .1 R1, .2 R2.",
    [
        S("/30 link",
          "Router-router linkində yalnız 2 ünvan lazımdır: /30 → 2² − 2 = 2 host. 10.0.0.0/30: network .0, R1 = .1, R2 = .2, broadcast .3. "
          "Static routing laboratoriyalarında router-router linki məhz belə qurulur. Real həyatda /31 da istifadə olunur (RFC 3021): point-to-point linkdə network/broadcast ayırmağa ehtiyac yoxdur, iki ünvanın ikisi də işlədilir.",
          "İki nəfərlik telefon xətti: üçüncü nömrəyə ehtiyac yoxdur.",
          "Provayder ofisinizə 203.0.113.4/30 verir: .5 sizin router, .6 provayderin router-idir. Bu \"WAN linki\"dir.",
          table=[["Link", "Network", "R1", "R2", "Broadcast"],
                 ["1", "10.0.0.0/30", "10.0.0.1", "10.0.0.2", "10.0.0.3"],
                 ["2", "10.0.0.4/30", "10.0.0.5", "10.0.0.6", "10.0.0.7"],
                 ["3", "10.0.0.8/30", "10.0.0.9", "10.0.0.10", "10.0.0.11"]]),
        S("/32 — tək host",
          "/32 bir ünvanın özüdür (mask 255.255.255.255). Router-in routing table-ında \"L\" (local) sətirləri /32-dir, loopback interfeyslərinə də adətən /32 verilir. "
          "SOC-da bloklama qaydalarında tək IP-ni /32 ilə yazırsınız: 198.51.100.200/32.",
          note="Bloklama siyahısına təsadüfən /24 yazmaq (198.51.100.0/24) yüzlərlə günahsız ünvanı da bloklayır. CIDR-i həmişə iki dəfə yoxlayın.", kind="soc"),
    ],
    [
        Q("q1", "/30 subnet-də neçə istifadə edilə bilən host var?", ["4", "2", "1", "6"], 1, "2² − 2 = 2."),
        Q("q2", "10.0.0.4/30 linkində ikinci router hansı ünvanı alır (birinci .5-dirsə)?", ["10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.4"], 0, ".4 network, .5 və .6 hostlar, .7 broadcast."),
        Q("q3", "Tək IP-ni bloklamaq üçün hansı prefiks yazılır?", ["/24", "/30", "/32", "/0"], 2, "/32 yalnız bir ünvan deməkdir."),
    ],
    [PT("t3-k", "İki router-i /30 ilə birləşdir", "ok", [
        ("do", "1941-in hər iki portu artıq LAN-lara qoşulub. Ona görə R1-i 2911 ilə əvəz edin (3 port: G0/0–G0/2) və ya ikinci router R2 (2911) əlavə edib R1 G0/2 ↔ R2 G0/0-u Copper Cross-Over ilə qoşun."),
        ("cmd", "R1(config-if)# ip address 10.0.0.1 255.255.255.252"),
        ("cmd", "R2(config-if)# ip address 10.0.0.2 255.255.255.252"),
        ("do", "Hər iki interfeysdə no shutdown."),
        ("cmd", "R1# ping 10.0.0.2"),
    ], "Ping uğurlu. show ip route-da C 10.0.0.0/30. (Serial link istəsəniz: router → Physical → gücü söndür → HWIC-2T modulunu sürüklə → yandır.)")],
)

VLSM = L(
    "vlsm", "VLSM — müxtəlif ölçülü subnet-lər",
    "VLSM (Variable Length Subnet Mask) — bir böyük bloku müxtəlif ölçülü subnet-lərə bölmək. Qayda: əvvəlcə ən böyük tələbi yerləşdirin.",
    [
        S("Niyə VLSM?",
          "Bütün subnet-lərə eyni ölçü vermək (FLSM) israfdır: 100 nəfərlik şöbəyə də, iki router arasındakı linkə də /25 versəniz, linkdə 124 ünvan boş qalır. "
          "VLSM hər tələbə ona uyğun ölçü verir: məs. 192.168.30.0/24-dən 100 host üçün /25, 50 host üçün /26, 20 host üçün /27, router linkləri üçün /30.",
          "Paltar ölçüsü kimi: hamıya XXL vermək əvəzinə hər kəsə öz ölçüsünü verirsiniz.",
          "Kiçik şirkətdə mühasibatlıq 12 nəfərdir, IT 5, satış 40. Hər birinə /24 vermək əvəzinə VLSM ilə bir /24 bloku bölürsünüz."),
        S("VLSM addımları",
          "1. Tələbləri böyükdən kiçiyə sıralayın.\n"
          "2. Hər tələb üçün ən kiçik uyğun prefiksi seçin (2ʰ − 2 ≥ host sayı).\n"
          "3. Blokun əvvəlindən başlayaraq ardıcıl yerləşdirin; hər yeni subnet əvvəlkinin broadcast-ından sonra başlayır.\n"
          "4. Yerləşdirdiyiniz subnet-in network ünvanı öz blok ölçüsünün qatı olmalıdır (məs. /26 yalnız .0, .64, .128, .192-də başlaya bilər).\n"
          "5. Sonda üst-üstə düşmə olmadığını yoxlayın."),
        S("İşlənmiş nümunə: 192.168.30.0/24",
          "Tələblər: Satış 100 host, Mühasibatlıq 50, IT 20, R1–R2 linki 2, R1–R3 linki 2.",
          table=[["Şöbə", "Host", "Prefiks", "Network", "Host aralığı", "Broadcast"],
                 ["Satış", "100", "/25", "192.168.30.0", ".1 – .126", ".127"],
                 ["Mühasibatlıq", "50", "/26", "192.168.30.128", ".129 – .190", ".191"],
                 ["IT", "20", "/27", "192.168.30.192", ".193 – .222", ".223"],
                 ["R1–R2 link", "2", "/30", "192.168.30.224", ".225 – .226", ".227"],
                 ["R1–R3 link", "2", "/30", "192.168.30.228", ".229 – .230", ".231"],
                 ["Ehtiyat", "—", "—", "192.168.30.232", ".232 – .255", "boş qalır"]],
          note="Ən böyükdən başlamasanız, böyük subnet blok sərhədinə düşmür və üst-üstə düşmə yaranır — bu, VLSM-də ən çox edilən səhvdir.", kind="warn"),
        S("Route summarization (qısa giriş)",
          "VLSM-in tərsi: bir neçə ardıcıl subnet-i bir böyük marşrutla elan etmək. 192.168.0.0/24 – 192.168.3.0/24 dörd şəbəkəsi = 192.168.0.0/22. Bu, routing cədvəllərini kiçildir. Ətraflı 16-cı modulda (Static Routing və OSPF)."),
    ],
    [
        Q("q1", "VLSM-də hansı tələb birinci yerləşdirilir?", ["Ən kiçik", "Ən böyük", "Əlifba sırası ilə", "Fərqi yoxdur"], 1, "Ən böyük subnet blok sərhədinə düzgün düşsün deyə birinci yerləşdirilir."),
        Q("q2", "20 host üçün ən qənaətli prefiks hansıdır?", ["/26", "/27", "/28", "/29"], 1, "/28 cəmi 14 host verir — çatmır; /27 30 host verir."),
        Q("q3", "/26 subnet aşağıdakı ünvanlardan hansında başlaya bilməz?", [".0", ".64", ".96", ".192"], 2, "/26 blok ölçüsü 64-dür: .0, .64, .128, .192. .96 64-ün qatı deyil."),
        Q("q4", "192.168.0.0/24 – 192.168.3.0/24 dörd şəbəkəsinin ümumiləşdirilmiş marşrutu hansıdır?", ["192.168.0.0/23", "192.168.0.0/22", "192.168.0.0/16", "192.168.3.0/22"], 1, "4 = 2² → prefiks 24 − 2 = /22."),
    ],
    [PT("t6-vlsm", "VLSM planını PT-də qur", "ok", [
        ("do", "Bir 2911 router (R1), üç 2960 switch və hər switch-ə bir PC qoyun: SATIŞ, MÜHASİBAT, IT."),
        ("cmd", "R1(config)# interface g0/0 → ip address 192.168.30.1 255.255.255.128 → no shutdown"),
        ("cmd", "R1(config)# interface g0/1 → ip address 192.168.30.129 255.255.255.192 → no shutdown"),
        ("cmd", "R1(config)# interface g0/2 → ip address 192.168.30.193 255.255.255.224 → no shutdown"),
        ("do", "PC-lərə uyğun subnet-lərdən IP verin: 192.168.30.10/25 GW .1; 192.168.30.140/26 GW .129; 192.168.30.200/27 GW .193."),
        ("cmd", "R1# show ip route"),
        ("check", "Hər PC-dən digər ikisinə ping edin."),
    ], "Routing table-da üç müxtəlif prefiksli C sətri (/25, /26, /27) görünür, bütün ping-lər uğurludur.")],
)

SUBNET_SOC = L(
    "subnet-soc", "Subnetting SOC işində",
    "SOC analitiki CIDR-i hər gün oxuyur: SIEM sorğularında, firewall qaydalarında, IOC siyahılarında və \"bu IP hansı seqmentdədir?\" sualında.",
    [
        S("Harada qarşınıza çıxır?",
          "• Asset/şəbəkə planı: \"10.20.5.0/24 — Mühasibatlıq, 10.20.9.0/26 — Serverlər\". Alert gələndə ilk sual: mənbə hansı seqmentdədir?\n"
          "• SIEM sorğuları: src_ip IN 10.20.0.0/16 kimi CIDR filtrləri. Yanlış prefiks ya hadisələri itirir, ya da səs-küy artırır.\n"
          "• Firewall/ACL qaydaları: \"yalnız admin jump host-ları (10.20.5.16/28) SSH edə bilər\". Prefiks səhv yazılıbsa, qayda nəzərdə tutulandan geniş olur.\n"
          "• Threat intel: IOC-lar bəzən CIDR şəklində gəlir (198.51.100.0/24). Bloklamadan əvvəl həmin blokda öz partnyorlarınızın olub-olmadığını yoxlayın.\n"
          "• Daxili/xarici ayrımı: RFC 1918 (10/8, 172.16/12, 192.168/16) daxili, qalanları xarici.",
          "CIDR SOC-un \"ünvan kitabçası\"dır: kimin hansı məhəllədə yaşadığını göstərir.",
          "Alert: \"10.20.9.37-dən 4444 portuna bağlantı\". Plan: 10.20.9.0/26 — server seqmenti. Server-dən gələn belə bağlantı iş stansiyasından gələndən daha ciddidir — prioritet yüksəlir."),
        S("Firewall qaydasında prefiks səhvi",
          "Qayda: permit tcp 10.20.5.0 0.0.0.255 → DB:22. Niyyət: yalnız 10.20.5.16/28 (jump host-lar). Nəticə: bütün 10.20.5.0/24 (254 host, o cümlədən adi iş stansiyaları) DB serverinə SSH edə bilir. "
          "SOC-un işi: anomal SSH girişini görəndə qaydanı yoxlamaq, prefiksi hesablamaq və düzəliş üçün tövsiyə yazmaq.",
          code="Niyyət:  10.20.5.16/28  → .17 – .30   (14 host)\nYazılıb: 10.20.5.0/24   → .1  – .254  (254 host)",
          note="Firewall dəyişikliyini SOC özü etmir — change request açır. Sizin töhfəniz: sübut (log), hesablanmış düzgün prefiks və risk izahı.", kind="soc"),
    ],
    [
        Q("q1", "10.20.5.77 ünvanı 10.20.5.16/28 aralığına daxildirmi?", ["Bəli", "Xeyr — /28 aralığı .16–.31-dir", "Yalnız gateway olsa", "Bəli, çünki ilk üç oktet eynidir"], 1, "/28 blok 16: .16–.31. 77 bu aralıqda deyil."),
        Q("q2", "Hansı ünvan RFC 1918 daxili ünvanı deyil?", ["10.5.5.5", "172.20.1.1", "192.168.50.5", "172.40.1.1"], 3, "172.16.0.0/12 aralığı 172.16–172.31-dir; 172.40.x xaricidir."),
        Q("q3", "IOC siyahısında 198.51.100.0/24 var. Bloklamadan əvvəl nə etməlisiniz?", ["Dərhal bloklamaq", "Həmin blokda öz iş partnyorlarınızın/xidmətlərinizin olub-olmadığını yoxlamaq", "Blokun yarısını bloklamaq", "Heç nə"], 1, "Geniş CIDR bloklama biznes trafiki kəsə bilər — əvvəl təsiri yoxlayın."),
    ],
)

LESSONS = (BINARY, MASK_CIDR, FOUR, EX24, EX25, EX26, HOST_TO_NET, P2P, VLSM, SUBNET_SOC)

FAQ = (
    ("Subnetting-i əzbərləmək lazımdır?", "Yalnız iki şeyi: bitlərin çəkisini (128 … 1) və /24–/30 cədvəlini. Qalanını blok ölçüsü üsulu ilə hesablayırsınız."),
    ("Niyə host sayından 2 çıxılır?", "Hər subnet-in ilk ünvanı network, sonuncusu broadcast-dır — heç biri cihaza verilmir. İstisna: /31 və /32."),
    ("Gateway həmişə .1 olmalıdır?", "Xeyr, bu sadəcə ənənədir. Gateway subnet-in istənilən host ünvanı ola bilər (.254 də çox işlənir), amma mütləq hostla eyni subnet-də olmalıdır."),
    ("Mask ilə wildcard-ı necə ayırım?", "Mask soldan 1-lərlə başlayır (255…), wildcard soldan 0-larla (0.0…). Wildcard = 255.255.255.255 − mask."),
    ("VLSM ilə FLSM fərqi nədir?", "FLSM-də bütün subnet-lər eyni ölçüdədir, VLSM-də hər subnet tələbə görə ölçülür. Müasir şəbəkələr VLSM istifadə edir."),
    ("/31 nə vaxt istifadə olunur?", "Yalnız point-to-point linklərdə (RFC 3021): iki ünvanın ikisi də router-lərə verilir, network/broadcast yoxdur."),
    ("Subnetting SOC analitikinə niyə lazımdır?", "Alert-in mənbəyini seqmentə bağlamaq, SIEM-də CIDR filtrləri yazmaq, firewall qaydalarının doğru olub-olmadığını yoxlamaq və IOC bloklarının təsirini qiymətləndirmək üçün."),
)

LAB = (
    T("s1", "subnet", "Subnet kalkulyatorunda 192.168.10.77/26 yazın: network ünvanı nədir?", "Blok 64: 64 ≤ 77 < 128 → 192.168.10.64.", accept=("192.168.10.64",), hint="Kalkulyator: 192.168.10.77/26 → Network"),
    T("s2", "subnet", "Eyni şəbəkənin broadcast ünvanı nədir?", "Növbəti blok .128 → broadcast .127.", accept=("192.168.10.127",), hint="Kalkulyator → Broadcast"),
    T("s3", "subnet", "172.16.5.0/28 şəbəkəsində neçə istifadə edilə bilən host var?", "4 host biti → 2⁴ − 2 = 14.", accept=("14",), hint="Kalkulyator: 172.16.5.0/28 → Usable hosts"),
    T("s4", "subnet", "10.1.1.77/27 üçün son istifadə edilə bilən host ünvanı nədir?", "Network .64, broadcast .95 → son host .94.", accept=("10.1.1.94",), hint="Kalkulyator: 10.1.1.77/27 → Last host"),
    T("s5", "subnet", "192.168.20.150 255.255.255.192 — bu host hansı şəbəkədədir?", "/26, blok 64: 128 ≤ 150 < 192 → 192.168.20.128.", accept=("192.168.20.128", "192.168.20.128/26"), hint="Kalkulyator IP və mask formatını da qəbul edir"),
    T("s6", "subnet", "10.20.5.16/28 üçün wildcard mask nədir?", "255.255.255.255 − 255.255.255.240 = 0.0.0.15.", accept=("0.0.0.15",), hint="Kalkulyator → Wildcard"),
    T("s7", "subnet", "172.16.37.5/20 hansı şəbəkəyə aiddir?", "Blok 3-cü oktetdə 16: 32 ≤ 37 < 48 → 172.16.32.0.", accept=("172.16.32.0", "172.16.32.0/20"), hint="Kalkulyator: 172.16.37.5/20"),
    T("s8", "evidence", "VLSM: 192.168.30.0/24-dən Satış (100 host) /25 olaraq .0-da yerləşdirilib. Mühasibatlıq (50 host) üçün növbəti düzgün subnet hansıdır?",
      "Satış .0–.127-ni tutur. 50 host üçün /26 lazımdır və o, 64-ün qatında başlamalıdır → 192.168.30.128/26.",
      options=("192.168.30.127/26", "192.168.30.128/26", "192.168.30.100/26", "192.168.30.128/25"), correct=1),
    T("s9", "evidence", "Yeni kompüter yalnız öz otağını görür. Səbəb nədir?",
      "Mask /16 (255.255.0.0) olduğu üçün kompüter 192.168.20.80-i öz şəbəkəsində sanır və gateway-ə göndərmək əvəzinə birbaşa ARP soruşur — cavab gəlmir. Düzgün mask 255.255.255.0-dır.",
      options=("Kabel qırılıb", "Subnet mask səhvdir (255.255.0.0) — kompüter başqa şəbəkəni lokal sanır", "DNS server yoxdur", "IP ünvanı dublikatdır"), correct=1,
      evidence="C:\\> ipconfig\n   IPv4 Address. . . . . . . . . . . : 192.168.10.44\n   Subnet Mask . . . . . . . . . . . : 255.255.0.0\n   Default Gateway . . . . . . . . . : 192.168.10.1\n\nC:\\> ping 192.168.20.80\nReply from 192.168.10.44: Destination host unreachable."),
    T("s10", "evidence", "Qayda niyyəti: yalnız 10.20.5.16/28 DB serverinə SSH edə bilsin. Hansı ACL girişi düzgündür?",
      "/28 → wildcard 0.0.0.15, başlanğıc .16. Digər variantlar ya bütün /24-ü açır, ya wildcard yerinə mask yazılıb, ya da səhv başlanğıc var.",
      options=("permit tcp 10.20.5.0 0.0.0.255 host 10.20.9.10 eq 22", "permit tcp 10.20.5.16 0.0.0.15 host 10.20.9.10 eq 22",
               "permit tcp 10.20.5.16 255.255.255.240 host 10.20.9.10 eq 22", "permit tcp 10.20.5.0 0.0.0.15 host 10.20.9.10 eq 22"), correct=1),
)

SOC = Soc(
    "Gecə DB serverinə gözlənilməz SSH: geniş firewall qaydası",
    "Bazar ertəsi səhər SIEM-də \"DB-PROD-01-ə qeyri-admin seqmentdən SSH\" xəbərdarlığı var. Şəbəkə planına görə SSH yalnız admin jump host-larından (10.20.5.16/28) icazəlidir. "
    "Sübutlara baxın, CIDR-ləri hesablayın (subnet kalkulyatorundan istifadə edin), qaydanın niyə bu girişi buraxdığını müəyyənləşdirin və ilk addımları yazın.",
    (
        ("Şəbəkə planı (sintetik)",
         "10.20.5.0/24    Ofis LAN (mühasibatlıq, satış iş stansiyaları)\n"
         "10.20.5.16/28   Admin jump host-ları (JH-01 .17, JH-02 .18)\n"
         "10.20.9.0/26    Server seqmenti (DB-PROD-01 10.20.9.10)\n"
         "10.20.9.64/26   Test serverləri"),
        ("Firewall qaydası FW-CORE (sintetik)",
         "rule 140  permit tcp 10.20.5.0 0.0.0.255  host 10.20.9.10 eq 22   ! \"admin SSH to DB\" — CHG-0611\n"
         "rule 999  deny ip any any log"),
        ("Firewall logu (sintetik)",
         "2026-12-14 02:13:41 ALLOW TCP 10.20.5.77:51544 -> 10.20.9.10:22 rule=140\n"
         "2026-12-14 02:13:58 ALLOW TCP 10.20.5.77:51560 -> 10.20.9.10:22 rule=140\n"
         "2026-12-14 02:21:07 DENY  TCP 10.20.9.70:40112 -> 10.20.9.10:22 rule=999"),
        ("DB-PROD-01 auth.log (sintetik)",
         "Dec 14 02:13:44 db-prod-01 sshd[2211]: Failed password for root from 10.20.5.77 port 51544 ssh2\n"
         "Dec 14 02:13:59 db-prod-01 sshd[2215]: Accepted password for dbbackup from 10.20.5.77 port 51560 ssh2"),
        ("Asset siyahısı",
         "10.20.5.77   WS-ACC-14   Mühasibatlıq iş stansiyası   istifadəçi: n.quliyeva"),
    ),
    (
        T("q1", "subnet", "10.20.5.77 admin jump host aralığına (10.20.5.16/28) daxildirmi? (bəli/xeyr)", "/28 aralığı 10.20.5.16 – 10.20.5.31-dir; .77 bu aralıqda deyil.",
          accept=("xeyr", "yox", "no")),
        T("q2", "subnet", "Rule 140 neçə istifadə edilə bilən host ünvanına SSH icazəsi verir?", "0.0.0.255 wildcard = /24 → 254 host. Niyyət isə /28 idi (14 host).",
          accept=("254",)),
        T("q3", "evidence", "Girişin buraxılmasının əsas səbəbi nədir?", "Rule 140-da wildcard /24-ü əhatə edir; WS-ACC-14 ofis LAN-ında olduğu üçün qaydaya uyğun gəlir.",
          options=("Firewall qırılıb", "Rule 140 nəzərdə tutulan /28 əvəzinə bütün 10.20.5.0/24-ü icazəli edir", "DB serverinin IP-si dəyişib", "Rule 999 işləmir"), correct=1),
        T("q4", "evidence", "10.20.9.70-dən gələn bağlantı niyə rədd edilib?", "10.20.9.70 test serverləri seqmentindədir (10.20.9.64/26); rule 140 yalnız 10.20.5.x mənbəyinə icazə verir, ona görə rule 999 rədd edib.",
          options=("Test seqmentindən (10.20.9.64/26) gəlir və heç bir permit qaydasına uyğun gəlmir", "DB serveri söndürülüb", "Port səhvdir", "Mənbə xaricidir"), correct=0),
        T("q5", "evidence", "İlk düzgün addımlar hansıdır?", "Uğurlu giriş var (dbbackup) — bu insident kimi araşdırılır: sessiyanı və hesabı yoxlamaq, WS-ACC-14-ü izolyasiya etmək, qaydanı /28-ə daraltmaq üçün change request açmaq.",
          options=("Heç nə — qayda icazə verib, deməli normaldır", "WS-ACC-14-ü izolyasiya etmək, dbbackup hesabını və sessiyasını yoxlamaq/bloklamaq, rule 140-ı 10.20.5.16 0.0.0.15-ə daraltmaq üçün change açmaq",
                   "Bütün firewall-u söndürmək", "Yalnız root parolunu dəyişmək"), correct=1),
    ),
    "Nə baş verdiyini (vaxt, mənbə, hədəf, hesab), qaydanın niyə buraxdığını (CIDR hesablaması ilə), riskin nə olduğunu və 3–4 ilk addımı yazın.",
    "14 dekabr 02:13-də mühasibatlıq iş stansiyası WS-ACC-14 (10.20.5.77) DB-PROD-01-ə (10.20.9.10) SSH ilə qoşulub: əvvəl root üçün uğursuz parol, 15 saniyə sonra dbbackup hesabı ilə uğurlu giriş. "
    "Bu, iş vaxtından kənar, qeyri-admin seqmentdən və xidməti hesabla edilən girişdir — insident kimi qiymətləndirilir.\n"
    "Səbəb firewall qaydasındadır: rule 140 \"admin SSH\" üçün yazılıb, amma 10.20.5.0 0.0.0.255 (= /24, 254 host) istifadə edir. Niyyət 10.20.5.16/28 (jump host-lar, .17–.30) idi. .77 /28-ə daxil deyil, amma /24-ə daxildir — ona görə buraxılıb. Test seqmentindən gələn cəhd isə rule 999 ilə rədd edilib.\n"
    "Addımlar: 1) WS-ACC-14-ü şəbəkədən izolyasiya etmək və istifadəçi ilə əlaqə; 2) dbbackup hesabını bloklamaq/parolunu dəyişmək, DB-PROD-01-də sessiya və əmrləri yoxlamaq; "
    "3) rule 140-ı permit tcp 10.20.5.16 0.0.0.15 host 10.20.9.10 eq 22-yə daraltmaq üçün təcili change request; 4) Tier 2-yə eskalasiya və son 30 gündə rule 140 ilə buraxılan bütün SSH-ləri yoxlamaq.",
    ("10.20.5.77 /28-ə daxil deyil, /24-ə daxildir", "Rule 140 254 hosta icazə verir, niyyət 14 idi", "dbbackup ilə uğurlu giriş — insident", "Qaydanı 10.20.5.16 0.0.0.15-ə daraltmaq (change request)"),
)

MODULE = TrackModule(
    key="subnetting", num=6, category="ip", title="Subnetting & VLSM", title_az="Subnetting və VLSM", icon="🧮",
    summary="İkilik sistem, mask və CIDR, wildcard, network/broadcast/host aralığı, /24–/30 və böyük şəbəkələr, host-dan şəbəkəni tapmaq, /30–/32, VLSM planlaması, route summarization və subnetting-in SOC işində tətbiqi.",
    lessons=LESSONS, faq=FAQ, lab=LAB,
    real_tools=(("Windows CMD", "ipconfig", "Öz IP, mask və gateway"), ("Windows CMD", "route print", "Kompüterin routing table-ı"),
                ("Cisco CLI", "show ip route", "Router-in hesabladığı network ünvanları (C sətirləri)"),
                ("Online/CLI", "ipcalc 192.168.10.77/26", "Linux-da subnet hesablaması (öz kompüterinizdə)")),
    soc=SOC, platform=(("Log Explorer — firewall logları", "/logs"), ("Alert Queue", "/alerts")),
)
