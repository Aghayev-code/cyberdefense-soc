"""Beginner layer for the Learning Center, in plain Azerbaijani.

For every section of every topic: a plain-language explanation and an everyday example, written for
someone with no security background. For every topic: two more multiple-choice questions and two
written (open) questions with a model answer and the points a good answer covers.

Model answers and correct options stay on the server and are returned only after the analyst has
answered. Nothing here describes a scenario's expected verdict.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Plain:
    simple: str
    example: str


@dataclass(frozen=True)
class Written:
    id: str
    text: str
    model_answer: str
    key_points: tuple[str, ...]


# (id, text, options, correct index, explanation)
ExtraQ = tuple[str, str, tuple[str, ...], int, str]

P = Plain
W = Written

PLAIN: dict[str, tuple[Plain, ...]] = {
    "soc-fundamentals": (
        P("SOC kompüter sistemlərinin \"mühafizə otağıdır\". Orada işləyən insanlar gecə-gündüz baxırlar ki, şirkətin kompüterlərində "
          "qəribə və ya təhlükəli bir şey baş verirmi. Nəsə görəndə tez yoxlayır və lazım olsa tədbir görürlər. MTTD \"nə qədər tez "
          "gördük\", MTTR isə \"nə qədər tez cavab verdik\" deməkdir.",
          "Ticarət mərkəzində mühafizəçilər bir otaqda oturub 24 saat kameralara baxırlar. Oğru içəri girəndən mühafizəçinin onu "
          "kamerada görməsinə qədər keçən vaxt MTTD-dir. Görəndən sonra yanına çatmasına qədər keçən vaxt isə MTTR-dir."),
        P("SOC-da hamı eyni işi görmür, pillələr var. Tier 1 (siz) birinci baxan adamdır: \"bu nədir, təhlükəlidirmi?\" sualına "
          "cavab verir. Çətin və ya ciddi işi Tier 2-yə ötürür. Tier 3 \"nəyə həyəcan siqnalı verilsin\" qaydalarını yazır. "
          "Manager isə hamının işini və vaxt limitlərini idarə edir.",
          "Xəstəxanaya oxşayır. Qəbul şöbəsindəki həkim (Tier 1) hər xəstəyə qısa baxır: kimisə evə göndərir, kimisə mütəxəssisə "
          "yönəldir. Mütəxəssis (Tier 2) ciddi xəstəni müalicə edir. Elmi işçilər (Tier 3) yeni diaqnoz üsulları hazırlayır. "
          "Baş həkim (Manager) bütün xəstəxananı idarə edir."),
        P("İş bir zəncir kimidir. Kompüterlər nə etdiklərini yazır (log). Qaydalar bu yazılara baxır və şübhəli bir şey görəndə "
          "siqnal verir (alert). Siz siqnalı yoxlayırsınız (investigation). Real təhlükədirsə, incident olur. Bütün sənədlər bir "
          "qovluğa yığılır (case) və sonda hesabat yazılır (report). Saytdakı hər səhifə bu zəncirin bir halqasıdır.",
          "Bankda belə olur. Bankomat hər əməliyyatı qeyd edir (log). Sistem görür ki, bir kartla 5 dəqiqədə 3 fərqli ölkədən pul "
          "çəkilib, və siqnal verir (alert). İşçi yoxlayır (araşdırma). Kart həqiqətən oğurlanıbsa, bu hadisədir (incident). "
          "Sənədlər qovluğa qoyulur (case) və rəhbərliyə hesabat yazılır (report)."),
    ),
    "siem": (
        P("SIEM şirkətdəki bütün kompüterlərin, serverlərin və şəbəkə cihazlarının yazdıqlarını bir yerə yığan proqramdır. "
          "Hamısını eyni formaya salır, saxlayır və qaydalarla yoxlayır. Qayda şübhəli bir şey tapanda alert yaradır.",
          "Bir məktəbin bütün siniflərindəki jurnalları bir kompüterə köçürdüyünüzü təsəvvür edin. Sonra proqram avtomatik baxır: "
          "\"bu həftə 3 gündən çox dərs buraxan şagird varmı?\" Tapanda direktora xəbər verir. SIEM də loglarla belə işləyir."),
        P("Hər cihaz eyni şeyi başqa adla yazır. Biri \"IpAddress\", biri \"srcip\", o biri \"id.orig_h\" yazır, amma hamısı eyni "
          "şeydir: haradan gəldi? Normalization bunları bir ada, məsələn \"source_ip\"-ə çevirir. Belə olanda bir axtarış hamısında "
          "işləyir.",
          "Üç dostunuz sizə ünvan göndərir. Biri \"küç.\", biri \"küçəsi\", biri \"str.\" yazır. Siyahını səliqəyə salmaq üçün "
          "hamısını eyni formada yazırsınız. Normalization də budur."),
        P("Correlation ayrı-ayrı kiçik hadisələri birləşdirib bir hekayə qurmaqdır. Hər biri tək-tək zərərsiz görünə bilər, "
          "birlikdə isə təhlükəli bir mənzərə yaranır.",
          "Qonşunuz sizə deyir ki, gecə qapınızın yanında yad adam görüb. Səhər qıfılda cızıqlar görürsünüz. Axşam isə velosipediniz "
          "yoxdur. Hər biri tək-tək çox şey demir, üçü birlikdə isə aydın hekayədir. SIEM-in correlation-u da belə işləyir."),
    ),
    "log-analysis": (
        P("Hər log sətrinə baxanda 5 sual verin: Kim? Nə etdi? Harada (hansı kompüterdə)? Haradan gəldi (hansı IP-dən)? Nə vaxt? "
          "Bu 5 cavabı bilirsinizsə, hadisəni başa düşmüsünüz. Qərarınızı əsaslandıranda da bu cavabları yazırsınız.",
          "Polis şahiddən soruşur: \"Kim idi? Nə etdi? Harada oldu? Haradan gəldi? Saat neçə idi?\" Analitik də hər logu belə "
          "\"dindirir\"."),
        P("Baseline \"normal vəziyyət\" deməkdir. Normalın nə olduğunu bilmədən qəribə olanı görmək olmaz. Bir dəfə parolu səhv "
          "yazmaq normaldır, 10 dəqiqədə 12 dəfə isə yox.",
          "Siz bilirsiniz ki, anbarın qapısı hər gün səhər 9-da açılır. Bir gün gecə 3-də açılırsa, bu dərhal diqqətinizi çəkir. "
          "\"Səhər 9\" baseline-dır, \"gecə 3\" isə anomaliyadır."),
        P("Dünyada fərqli saat zonaları var. Bakıda saat 15:00 olanda Londonda 11:00 olur. Səhv salmamaq üçün sayt bütün vaxtları "
          "bir standartda, UTC-də saxlayır. Logları müqayisə edəndə hamısının eyni zonada olduğuna əmin olun.",
          "Siz Bakıdan, dostunuz Londondan yazır: \"saat 11-də gəldim\". Siz isə \"saat 13-də getdim\" yazırsınız. Kim əvvəl idi? "
          "Saat zonasını bilmədən deyə bilməzsiniz. UTC bu qarışıqlığı aradan qaldırır."),
    ),
    "windows-logs": (
        P("Windows hər girişi nömrə ilə yazır: 4624 uğurlu giriş, 4625 uğursuz giriş, 4634 çıxışdır. LogonType isə girişin necə "
          "edildiyini göstərir: 2 klaviatura ilə, 3 şəbəkə üzərindən, 5 xidmət (proqram) tərəfindən, 10 uzaqdan (RDP).",
          "Binanın elektron qapısı hər girişi qeyd edir: \"kart qəbul edildi\" (4624), \"kart rədd edildi\" (4625), \"çıxdı\" "
          "(4634). LogonType isə hansı qapıdan girildiyini göstərir: əsas qapı (2), arxa qapı (3), yük qapısı (5) və ya "
          "uzaqdan, telefonla açılan qapı (10)."),
        P("Bu nömrələr hesablarla nə edildiyini göstərir: yeni hesab yaradıldı (4720), parol sıfırlandı (4724), kimsə qrupa əlavə "
          "edildi (4728/4732/4756), hesab bloklandı (4740), blok açıldı (4767). 4672 isə \"admin səlahiyyəti ilə girdi\" "
          "deməkdir.",
          "Ofisdə yeni işçiyə kart verilir (4720), unudulmuş PIN yenilənir (4724), kiməsə \"server otağına giriş\" icazəsi verilir "
          "(qrupa əlavə etmək). Çox səhv PIN yazılanda kart bloklanır (4740). Bunların hamısı kadrlar şöbəsinin jurnalına yazılır."),
        P("4688 kompüterdə yeni proqramın işə düşdüyünü göstərir: hansı proqram, hansı əmrlə, kim onu açıb. 4104 PowerShell "
          "skriptinin məzmununu yazır. 1102 isə \"jurnal təmizləndi\" deməkdir. Bu, demək olar ki, həmişə ciddi xəbərdir, çünki "
          "kimsə izləri silə bilər.",
          "Mağazada kassa aparatı hər əməliyyatı lentə yazır. Bir gün kimsə lenti kəsib atır (1102). Bu, özlüyündə oğurluq deyil, "
          "amma çox güclü siqnaldır ki, kimsə nəyisə gizlətmək istəyir."),
    ),
    "linux-logs": (
        P("Linux serverlərə adətən SSH ilə uzaqdan girilir. \"Failed password\" uğursuz cəhd, \"Accepted\" uğurlu giriş, "
          "\"Invalid user\" isə \"belə istifadəçi ümumiyyətlə yoxdur\" deməkdir. Sonuncu çox vaxt avtomatik robotların təxmin "
          "etməyə çalışdığını göstərir.",
          "Kimsə binanın domofonunda bir-bir bütün mənzil nömrələrini yığır: \"1-ci mənzil? 2-ci? admin?\" Mövcud olmayan "
          "mənzili yığmaq (Invalid user) göstərir ki, bu adam buranı tanımır, sadəcə təsadüfi yoxlayır."),
        P("sudo adi istifadəçinin \"bir anlıq böyük səlahiyyət\" alıb əmr icra etməsidir. Log kimin, kimin adından (adətən root) "
          "hansı əmri icra etdiyini yazır. PAM Linux-un giriş yoxlama sistemidir və o da öz qeydlərini yazır.",
          "Ofisdə adi işçi seyfi aça bilmir. Müdirin icazəsi ilə bir dəfəlik açar alır, seyfi açır və jurnala yazılır: \"Əli, "
          "müdirin icazəsi ilə, seyfi açdı\". sudo logu da elə bu jurnaldır."),
        P("İnternetə açıq hər serverə gün ərzində minlərlə uğursuz giriş cəhdi olur. Bu, adi haldır. Əsas sual budur: həmin "
          "mənbədən uğurlu giriş (Accepted) olubmu? Olmayıbsa, qapını bağlamaq kifayətdir. Olubsa, kimsə içəri girmiş ola bilər.",
          "Evinizin qapısını gün ərzində çoxları yoxlayır: kuryerlər, yanlış ünvana gələnlər. Narahat olmalı olduğunuz an qapının "
          "həqiqətən açıldığı andır."),
    ),
    "alert-triage": (
        P("Triage hər alertə qısa baxıb \"bu nə qədər təcilidir?\" sualına cavab verməkdir. Məqsəd hər şeyi dərindən araşdırmaq "
          "deyil. Məqsəd vacib olanı əvvəl görmək və heç nəyi qaçırmamaqdır.",
          "Təcili yardım şöbəsinə eyni anda 10 xəstə gəlir. Həkim hamını növbə ilə müalicə etmir. Əvvəlcə qısa baxır: ürək "
          "tutması olanı dərhal içəri alır, barmağı kəsilən isə gözləyə bilər. Bu, triage-dır."),
        P("Alertin nə qədər vacib olduğu bir neçə şeydən asılıdır: ciddilik, qaydanın nə qədər etibarlı olduğu, hansı kompüterin "
          "iştirak etdiyi (adi noutbuk, yoxsa əsas server), hesabın admin olub-olmadığı, mənbənin xaricdən gəlib-gəlmədiyi. Sayt hər "
          "amilin neçə bal verdiyini açıq göstərir.",
          "Siqnalizasiya iki yerdə işləyir: anbarda və bank seyfində. Hər ikisi \"hərəkət aşkarlandı\" deyir, amma seyfə daha tez "
          "qaçırsınız, çünki orada itirə biləcəyiniz şey daha qiymətlidir. Asset-in vacibliyi də budur."),
        P("Araşdırmanın sonunda 4 cavabdan birini seçirsiniz. True Positive: həqiqətən pis bir şey olub. False Positive: həyəcan "
          "səhv idi, belə bir şey olmayıb. Benign Positive: həqiqətən olub, amma icazəli və zərərsizdir. Inconclusive: əlimdəki "
          "məlumatla qərar verə bilmirəm.",
          "Evin siqnalizasiyası işə düşür. Oğru girib: True Positive. Pişik sensorun qarşısından keçib, insan yoxdur: False "
          "Positive. Usta gəlib, siz özünüz açar vermisiniz: Benign Positive. Kamera işləmir və bilmək mümkün deyil: "
          "Inconclusive."),
    ),
    "incident-response": (
        P("Hadisəyə cavab 4 mərhələdən ibarətdir. Əvvəlcədən hazırlaşmaq. Hadisəni görüb anlamaq. Yayılmasının qarşısını almaq, "
          "təhlükəni təmizləmək və işi bərpa etmək. Sonda \"nədən dərs çıxardıq?\" sualına cavab vermək.",
          "Yanğınla müqayisə edin. Əvvəlcədən yanğınsöndürən alırsınız (hazırlıq). Tüstünü görürsünüz (aşkarlama). Qapını bağlayırsınız "
          "ki, alov yayılmasın (containment). Alovu söndürürsünüz (eradication). Otağı təmir edirsiniz (recovery). Sonda "
          "düşünürsünüz ki, yanğın niyə başladı və bir daha olmaması üçün nə etməli (lessons learned)."),
        P("Siz Tier 1 olaraq hadisəni görür, sübut toplayır və \"bunu yuxarı ötürmək lazımdır\" qərarını əsaslandırırsınız. "
          "Kompüteri şəbəkədən ayırmaq və ya hesabı bloklamaq kimi ciddi addımları adətən Tier 2 təsdiqləyir.",
          "Futbolda xətt hakimi bayrağı qaldırır və nə gördüyünü deyir. Penalti və ya qırmızı vərəqə qərarını isə baş hakim verir."),
        P("Hər şeyi yuxarı ötürmək düzgün deyil, heç nəyi ötürməmək də. Hesab ələ keçirilibsə, zərərli proqram işə düşübsə, "
          "məlumat çıxarılıbsa, ötürmək lazımdır. Uğursuz bir cəhd isə adətən ötürmək tələb etmir: qeyd edib bağlamaq kifayətdir.",
          "Hər dəfə qonşunun iti hürəndə polisə zəng etsəniz, polis həqiqi hadisəyə gecikər. Qapınız sındırılıbsa isə dərhal zəng "
          "etmək lazımdır. Eskalasiya da belə ölçülü olmalıdır."),
    ),
    "mitre-attack": (
        P("MITRE ATT&CK hücumçuların nə etdiyini sistemli şəkildə yazan böyük bir kataloqdur. Taktika hücumçunun MƏQSƏDİDİR "
          "(nəyə çalışır?). Texnika isə ÜSULDUR (bunu necə edir?). Hər texnikanın kodu var, məsələn T1110 parol təxmin etməkdir.",
          "Oğrunun məqsədi evə girməkdir (taktika). Bunu müxtəlif üsullarla edə bilər: pəncərəni sındırar, qıfılı açar, ya da "
          "açarı oğurlayar (texnika). \"Açarı oğurlamaq\"ın da növləri ola bilər, məsələn xalçanın altındakı ehtiyat açarı tapmaq "
          "(sub-texnika)."),
        P("SOC-da MITRE alertləri ortaq dildə adlandırmaq üçün istifadə olunur. Dünyanın hər yerində analitiklər \"T1110\" deyəndə "
          "eyni şeyi başa düşür. Həm də \"hansı hücum növlərini görə bilirik, hansıları yox?\" sualına cavab verməyə kömək edir.",
          "Həkimlər xəstəlikləri beynəlxalq kodlarla yazır. Bakıdakı həkimin yazdığını Tokiodakı həkim də dərhal başa düşür. "
          "MITRE də təhlükəsizlik üçün belə ortaq dildir."),
        P("Bu sayt MITRE-dan yalnız müdafiə üçün istifadə edir: hər hücum növü logda necə görünür və necə araşdırılır. Hücumun "
          "necə edildiyi öyrədilmir.",
          "Polis akademiyasında saxta pulu necə tanımağı öyrədirlər, necə çap etməyi yox."),
    ),
    "detection-engineering": (
        P("Qayda \"nəyə alert yaradılsın\" sualına cavabdır. Qaydanın 4 hissəsi var. Hansı loglara baxmalı? Hansı sətir uyğun "
          "gəlir? Neçə dəfə təkrarlanmalıdır? Hansı vaxt ərzində?",
          "Bank kartı qaydası belə ola bilər: \"Bir kartla (hansı loglar) xaricdən edilən ödəniş (hansı sətir) 10 dəqiqədə 3 dəfədən "
          "çox olarsa (neçə dəfə, hansı vaxt ərzində), sahibinə SMS göndər.\""),
        P("Threshold (hədd) aşağı olanda qayda çox şeyi tutur, amma çox da yalan həyəcan verir. Hədd yüksək olanda az yalan həyəcan "
          "olur, amma bəzi hücumlar qaçırılır. Tuning bu ikisi arasında düzgün nöqtəni tapmaqdır.",
          "Avtomobil siqnalizasiyası çox həssas olanda yanından keçən pişik də onu işə salır və bir müddət sonra heç kim ona fikir "
          "vermir. Çox zəif olanda isə şüşəni sındırsalar belə səsi çıxmır. Düzgün ayarı tapmaq tuning-dir."),
        P("Qaydanı real işə buraxmadan əvvəl hazır, cavabı məlum olan məlumat üzərində yoxlamaq lazımdır: neçəsini düz tutdu, neçə "
          "yalan həyəcan verdi, neçəsini qaçırdı. Saytdakı Testing Lab elə bunu edir.",
          "Yeni tüstü detektorunu tavana bərkitməzdən əvvəl düyməsini basıb yoxlayırsınız ki, həqiqətən işləyir."),
    ),
    "false-positives": (
        P("Qaydanın 4 nəticəsi ola bilər. TP: pis şey olub və qayda tutub. FP: pis şey olmayıb, amma qayda yenə həyəcan verib. FN: "
          "pis şey olub, amma qayda görməyib. TN: heç nə olmayıb və qayda da susub. Ən təhlükəlisi FN-dir, çünki görmədiyiniz şeyə "
          "cavab verə bilməzsiniz.",
          "Hava limanında metal detektoru. Bıçaqlı adamı tutdu: TP. Kəmər tokasına görə səs verdi: FP. Bıçağı buraxdı: FN, ən "
          "pis hal. Heç nəsi olmayan adamı buraxdı: TN."),
        P("Precision: qaydanın verdiyi həyəcanların neçə faizi həqiqidir. Recall: həqiqi hadisələrin neçə faizini tuta bilir. "
          "FP çox olanda analitiklər yorulur və diqqətləri azalır (alert fatigue). Recall aşağı olanda isə hücumlar qaçırılır.",
          "Balıq tutursunuz. Torunuza 10 şey düşüb: 8-i balıqdır, 2-si köhnə ayaqqabı. Precision 80%-dir. Göldə isə 20 balıq var "
          "idi, siz 8-ni tutmusunuz. Recall 40%-dir."),
        P("Saytda bunu özünüz yoxlaya bilərsiniz. Testing Lab-da bir qaydanı seçin və baxın: hansı hallarda düz tutdu, hansı "
          "hallarda yalan həyəcan verdi. Məsələn, köhnə parolu yadda saxlamış bir proqram eyni hesabla dəfələrlə girməyə çalışa "
          "bilər. Bu, hücuma bənzəyir, amma deyil.",
          "Telefonunuz köhnə Wi-Fi parolunu yadda saxlayıb. Parolu dəyişdiyiniz gün o, səhv parolla saatda 50 dəfə qoşulmağa "
          "çalışır. Router bunu hücum kimi görə bilər, amma sadəcə köhnə parol unudulmayıb."),
    ),
    "evidence-handling": (
        P("Sübut qərarınızı dəstəkləyən konkret faktdır: bir log sətri, bir IP yoxlaması, işçinin kim olduğu haqqında qeyd. "
          "Vacib olan təkcə sübutun özü deyil, onun nə göstərdiyidir. Hər sübuta \"bu nəyi sübut edir?\" sualının cavabını yazın.",
          "Məhkəmədə \"bu bıçaqdır\" demək kifayət deyil. \"Bu bıçaqda şübhəlinin barmaq izi var\" demək lazımdır. Sübutun mənası "
          "budur."),
        P("Chain of custody sübutu kimin, nə vaxt götürdüyünü və nə etdiyini göstərən, dəyişdirilə bilməyən qeyddir. Saytda hər "
          "sübutun \"barmaq izi\" (SHA-256 hash) var və \"Verify\" düyməsi sübutun dəyişmədiyini yoxlayır. Sübut silinmir. Səhv "
          "toplanıbsa, səbəbi yazılaraq geri götürülür.",
          "Poçtla möhürlənmiş bağlama göndərirsiniz. Hər məntəqədə kim aldı, saat neçədə, möhür toxunulmazdımı, hamısı qeyd olunur. "
          "Sonda alan əmin olur ki, yolda heç kim bağlamanı açmayıb."),
        P("Çox sübut yığmaq yaxşı araşdırma demək deyil. Mentor əlaqəsiz sübutlara mənfi bal verir. Amma alertin özündən kənara "
          "çıxıb həlledici faktı tapsanız (pivot), bu çox yaxşı qiymətləndirilir.",
          "Detektiv bütün şəhərin şəkillərini çəkib dosyeyə qoymur. Yalnız işə aid olanları qoyur. Amma hamının fikir vermədiyi, "
          "işi həll edən kiçik bir izi tapırsa, ən böyük uğur odur."),
    ),
    "reporting": (
        P("Hesabatın hissələri var: rəhbərlik üçün qısa xülasə, nə baş verdi, necə aşkarlandı, vaxt ardıcıllığı, sübutlar, "
          "təhlil, MITRE, təsir, qərar və tövsiyələr. Saytdakı redaktor bu hissələri doldurmağa kömək edir və keyfiyyətə bal verir.",
          "Avtomobil qəzasından sonra yazılan protokola oxşayır: nə oldu, saat neçədə, kim iştirak etdi, şahidlər, ziyan nə qədərdir "
          "və nə etmək lazımdır."),
        P("Faktı fərziyyədən ayırın: \"gördüm\" ilə \"ehtimal edirəm\" fərqlidir. Hər iddianın yanında sübut nömrəsini yazın "
          "(EVD-..., EVT-...). Vaxtları UTC ilə yazın. Rəhbərlik üçün olan xülasədə texniki sözlərdən qaçın.",
          "Hava proqnozu \"sabah yağış yağacaq\" demir, \"yağış ehtimalı 70%-dir\" deyir. Hesabat da bildiyini və ehtimal etdiyini "
          "ayıraraq yazmalıdır."),
        P("Tövsiyə konkret olmalıdır: kim, nəyi, necə etməlidir. \"Təhlükəsizliyi artırın\" heç nə demir. \"Filan hesabın parolunu "
          "dəyişin və iki addımlı təsdiqi aktivləşdirin\" isə dərhal icra edilə bilər.",
          "Usta \"maşın pis işləyir\" deyirsə, faydası yoxdur. \"Əyləc bəndləri yeyilib, bu həftə dəyişmək lazımdır\" deyirsə, "
          "nə edəcəyinizi bilirsiniz."),
    ),
}

EXTRA_QUESTIONS: dict[str, tuple[ExtraQ, ...]] = {
    "soc-fundamentals": (
        ("q4", "SOC nə üçün 7/24 (gecə-gündüz) işləyir?",
         ("Çünki işçilər gecə işləməyi sevir", "Hücumlar istənilən vaxt, o cümlədən gecə və bayramlarda baş verə bilər",
          "Çünki loglar yalnız gecə yazılır", "Qanun yalnız gecə işləməyi tələb edir"), 1,
         "Hücumçu iş saatını gözləmir. Görülməyən hər saat ona daha çox imkan verir, ona görə izləmə fasiləsiz olmalıdır."),
        ("q5", "İş axınının düzgün ardıcıllığı hansıdır?",
         ("Alert → Log → Report → Incident", "Log → Alert → Araşdırma → Incident → Case → Report",
          "Report → Case → Log → Alert", "Incident → Log → Alert → Report"), 1,
         "Hər şey logdan başlayır. Qayda alert yaradır, analitik araşdırır, təsdiqlənsə incident olur, sonra case və hesabat gəlir."),
    ),
    "siem": (
        ("q4", "SIEM-in əsas işi hansıdır?",
         ("Kompüterləri viruslardan təmizləmək", "Müxtəlif mənbələrdən logları toplamaq, vahid formaya salmaq və qaydalarla yoxlamaq",
          "İnterneti sürətləndirmək", "Parolları yadda saxlamaq"), 1,
         "SIEM \"toplayan və yoxlayan\" sistemdir. Virusu təmizləmək antivirus və ya EDR-in işidir."),
        ("q5", "Retention nəyi bildirir?",
         ("Logların nə qədər müddət saxlandığını", "Alertlərin sayını", "Şəbəkənin sürətini", "Analitiklərin sayını"), 0,
         "Retention logların saxlanma müddətidir. Köhnə hadisəni araşdırmaq üçün loglar kifayət qədər uzun saxlanmalıdır."),
    ),
    "log-analysis": (
        ("q4", "Raw log nədir?",
         ("Sistemin yazdığı orijinal, dəyişdirilməmiş sətir", "Analitikin yazdığı xülasə", "Silinmiş log", "Şifrələnmiş parol"), 0,
         "Raw log mənbənin yazdığı orijinal mətndir. Normallaşdırılmış sahələrdə şübhə yarananda orijinala baxılır."),
        ("q5", "Logda vaxtlar hansı standartda saxlanılır?", ("Bakı vaxtı", "UTC", "Hər kompüterin öz vaxtı", "Vaxt saxlanmır"), 1,
         "Platforma vaxtları UTC-də saxlayır ki, fərqli mənbələrin ardıcıllığı qarışmasın."),
    ),
    "windows-logs": (
        ("q4", "Event ID 1102 niyə ciddi hesab olunur?",
         ("Kompüter söndürülüb", "Security log təmizlənib; bu, izlərin silinməsinə işarə ola bilər", "Yeni istifadəçi yaradılıb",
          "Uğurlu giriş olub"), 1,
         "Log təmizlənməsi nadir və çox vaxt planlaşdırılmamış hərəkətdir. Kimsə etdiklərini gizlətməyə çalışa bilər."),
        ("q5", "Uğurlu giriş hansı Event ID ilə qeyd olunur?", ("4624", "4625", "4740", "4720"), 0,
         "4624 uğurlu girişdir. 4625 uğursuz giriş, 4740 hesabın bloklanması, 4720 yeni hesabın yaradılmasıdır."),
    ),
    "linux-logs": (
        ("q4", "'Accepted publickey for deploy' qeydi nə deməkdir?",
         ("Uğursuz giriş cəhdi", "deploy istifadəçisi açarla uğurla daxil olub", "deploy istifadəçisi silinib", "Server yenidən başladılıb"), 1,
         "Accepted uğurlu giriş deməkdir. publickey girişin parolla deyil, açarla edildiyini göstərir."),
        ("q5", "Debian/Ubuntu-da autentifikasiya logları hansı faylda saxlanılır?",
         ("/var/log/auth.log", "/etc/passwd", "/home/user/notes.txt", "/tmp/log"), 0,
         "Debian/Ubuntu-da /var/log/auth.log, RHEL ailəsində /var/log/secure istifadə olunur."),
    ),
    "alert-triage": (
        ("q4", "Triage-ın məqsədi nədir?",
         ("Hər alerti saatlarla araşdırmaq", "Alertləri tez qiymətləndirib düzgün ardıcıllıqla işləmək və vacibini qaçırmamaq",
          "Bütün alertləri bağlamaq", "Alertləri silmək"), 1,
         "Triage sıralama və ilkin qiymətləndirmədir. Dərin araşdırma ondan sonra gəlir."),
        ("q5", "Qayda işləyib, amma heç bir zərərli fəaliyyət yoxdur (məs. qayda başqa bir şeyi səhvən tutub). Bu hansı nəticədir?",
         ("True Positive", "False Positive", "Benign Positive", "Inconclusive"), 1,
         "False Positive: qaydanın axtardığı şey baş verməyib, həyəcan səhvdir."),
    ),
    "incident-response": (
        ("q4", "Hadisədən sonra 'nədən dərs çıxardıq?' sualı hansı mərhələdir?",
         ("Preparation", "Containment", "Post-Incident Activity (Lessons learned)", "Detection"), 2,
         "Son mərhələdə proses təhlil edilir ki, eyni hadisə təkrarlanmasın və ya daha tez aşkarlansın."),
        ("q5", "Platformada containment addımlarını kim qeyd edə bilər?",
         ("İstənilən istifadəçi", "Yalnız incidents:manage icazəsi olan senior analitik (shift lead)", "Heç kim", "Yalnız sistem"), 1,
         "Containment ciddi addımdır və senior səviyyədə təsdiqlənir. Junior analitik qeyd əlavə edə bilər."),
    ),
    "mitre-attack": (
        ("q4", "Taktika ilə texnika arasındakı fərq nədir?",
         ("Fərq yoxdur", "Taktika məqsəddir (niyə), texnika üsuldur (necə)", "Taktika üsuldur, texnika məqsəddir",
          "Texnika yalnız Linux üçündür"), 1,
         "Məsələn, Credential Access taktikadır (məqsəd: kredensial əldə etmək), Brute Force (T1110) isə texnikadır (üsul)."),
        ("q5", "Bu platforma MITRE ATT&CK-dan nə üçün istifadə edir?",
         ("Hücum etməyi öyrətmək üçün", "Yalnız müdafiə: təsnifat və araşdırma istinadı kimi", "Reklam üçün", "Logları silmək üçün"), 1,
         "Platforma hər texnikanın logda necə göründüyünü və necə araşdırıldığını göstərir, hücum təlimatı vermir."),
    ),
    "detection-engineering": (
        ("q4", "Tuning nədir?",
         ("Qaydanı silmək", "Qaydanı yalan həyəcanları azaltmaq və ya əhatəsini artırmaq üçün tənzimləmək", "Logları sıxışdırmaq",
          "Alerti bağlamaq"), 1,
         "Tuning qaydanın həssaslığı ilə səs-küyü arasında balans tapmaqdır."),
        ("q5", "Testing Lab-da dəyişdirdiyiniz hədd (threshold) saxlanmış qaydaya təsir edirmi?",
         ("Bəli, dərhal dəyişir", "Xeyr, tuning parametrləri yalnız test üçündür", "Qayda silinir", "Bütün alertlər bağlanır"), 1,
         "Lab-da sınaq təhlükəsizdir. Saxlanmış qayda dəyişmir."),
    ),
    "false-positives": (
        ("q4", "Qayda 6 hücumu tutub, 4-nü qaçırıb. Recall neçədir?", ("40%", "60%", "100%", "6%"), 1,
         "Recall = TP / (TP + FN) = 6 / (6 + 4) = 0.6 = 60%."),
        ("q5", "Alert fatigue nədir?",
         ("Alertlərin avtomatik silinməsi", "Çox sayda yalan həyəcan səbəbindən analitikin diqqətinin azalması", "Serverin yorulması",
          "Növbənin bitməsi"), 1,
         "Çox FP olanda analitiklər alertlərə \"yenə səhvdir\" kimi baxmağa başlayır və həqiqi hücumu qaçıra bilərlər."),
    ),
    "evidence-handling": (
        ("q4", "Sübut toplayanda ən vacib sual hansıdır?",
         ("Sübut nə qədər böyükdür?", "Bu sübut nəyi göstərir və qərarımı necə dəstəkləyir?", "Sübut hansı rəngdədir?",
          "Neçə sübut toplamışam?"), 1,
         "Sübutun dəyəri onun mənasındadır. Mənası yazılmayan sübut zəifdir."),
        ("q5", "Çox sayda əlaqəsiz sübut toplamaq necə qiymətləndirilir?",
         ("Müsbət, çox olması yaxşıdır", "Mənfi, keyfiyyət kəmiyyətdən vacibdir", "Heç təsir etmir", "Avtomatik True Positive verir"), 1,
         "Mentor əlaqəsiz sübutları mənfi qiymətləndirir. Həlledici faktları tapmaq isə müsbət qiymətləndirilir."),
    ),
    "reporting": (
        ("q4", "Hesabatda vaxtlar necə göstərilməlidir?", ("Təxmini", "UTC ilə", "Yalnız tarix", "Göstərilmir"), 1,
         "UTC fərqli mənbələrin və oxucuların vaxtı eyni anlamasını təmin edir."),
        ("q5", "Hansı cümlə faktı fərziyyədən düzgün ayırır?",
         ("Hücumçu Rusiyadandır", "Giriş 203.0.113.19 IP-dən müşahidə edildi (EVD-12); mənbənin VPN olması ehtimal olunur",
          "Hər şey aydındır", "Yəqin ki, hücum idi"), 1,
         "Müşahidə sübutla göstərilir, ehtimal isə açıq şəkildə ehtimal kimi yazılır."),
    ),
}

WRITTEN: dict[str, tuple[Written, ...]] = {
    "soc-fundamentals": (
        W("w1", "Öz sözlərinizlə yazın: alert ilə incident arasında fərq nədir? Gündəlik həyatdan bir nümunə də əlavə edin.",
          "Alert sadəcə bir siqnaldır: qayda şübhəli bir şey görüb, amma hələ heç nə təsdiqlənməyib. Ola bilər həyəcan səhvdir. "
          "Incident isə araşdırmadan sonra həqiqətən təhlükəli olduğu təsdiqlənən və cavab tədbiri tələb edən hadisədir. Məsələn, "
          "ev siqnalizasiyasının işə düşməsi alertdir. Yoxlayıb oğrunun içəri girdiyini görmək isə incidentdir.",
          ("Alert hələ təsdiqlənməmiş siqnaldır", "Alert səhv (False Positive) ola bilər",
           "Incident araşdırma ilə təsdiqlənir", "Incident cavab tədbiri tələb edir")),
        W("w2", "Tier 1 analitik (yəni siz) gün ərzində hansı işləri görür? 3–4 əsas işi sadalayın.",
          "Tier 1 alert növbəsinə baxır və alertləri təciliyə görə sıralayır (triage). Alertləri özünə götürüb araşdırır: logları "
          "oxuyur, IP və istifadəçini yoxlayır. Sübut toplayır. Sonda qərar verir: bağlamaq, yoxsa Tier 2-yə ötürmək. Növbənin "
          "sonunda açıq işləri növbəti analitikə ötürür (handover).",
          ("Alertləri sıralamaq (triage)", "Araşdırma və sübut toplamaq", "Qərar vermək: bağlamaq və ya eskalasiya",
           "Növbə ötürmə (handover)")),
    ),
    "siem": (
        W("w1", "Normalization nədir və nə üçün lazımdır? Sadə misalla izah edin.",
          "Hər cihaz eyni məlumatı fərqli adla yazır: biri \"IpAddress\", biri \"srcip\". Normalization bunları bir ümumi ada, "
          "məsələn \"source_ip\"-ə çevirir. Belə olanda bir qayda və ya bir axtarış bütün mənbələrdə işləyir. Misal: müxtəlif "
          "adamların fərqli yazdığı ünvanları bir formada yazmaq.",
          ("Fərqli mənbələr fərqli sahə adları işlədir", "Normalization onları vahid ada gətirir",
           "Bir qayda bütün mənbələrdə işləyə bilir")),
        W("w2", "Correlation nədir? Tək-tək zərərsiz görünən, amma birlikdə şübhəli olan iki hadisəyə nümunə yazın.",
          "Correlation ortaq bir şeyə (eyni istifadəçi, eyni IP, eyni kompüter) və vaxta görə ayrı hadisələri birləşdirməkdir. "
          "Nümunə: bir IP-dən bir neçə uğursuz giriş cəhdi, az sonra isə eyni IP-dən uğurlu giriş. Ayrılıqda hər ikisi adi "
          "görünə bilər, birlikdə isə parolun tapıldığını göstərə bilər.",
          ("Ortaq atribut (istifadəçi/IP/host)", "Vaxt pəncərəsi", "Birlikdə yeni məna yaranır")),
    ),
    "log-analysis": (
        W("w1", "Bir log sətrinə baxanda hansı 5 suala cavab axtarırsınız? Hər birinin logda hansı sahədə olduğunu yazın.",
          "Kim? İstifadəçi adı (username). Nə etdi? Hadisənin növü (event_type, action). Harada? Kompüterin adı (hostname). "
          "Haradan? Mənbə IP (source_ip). Nə vaxt? Vaxt (timestamp, UTC).",
          ("Kim: username", "Nə: event_type/action", "Harada: hostname", "Haradan: source_ip", "Nə vaxt: timestamp")),
        W("w2", "Baseline nədir? Niyə onu bilmədən anomaliyanı tapmaq çətindir? Öz həyatınızdan bir nümunə yazın.",
          "Baseline normal vəziyyətin təsviridir: adətən nə baş verir, nə qədər, nə vaxt. Normalı bilmirsinizsə, nəyin qəribə "
          "olduğunu deyə bilməzsiniz. Hər şey ya şübhəli, ya da normal görünür. Nümunə: uşağınız hər gün 14:00-da məktəbdən gəlir. "
          "Bir gün 18:00-a qədər gəlmirsə, narahat olursunuz.",
          ("Baseline normalın təsviridir", "Anomaliya normaldan kənara çıxmaqdır", "Konkret gündəlik nümunə")),
    ),
    "windows-logs": (
        W("w1", "4624, 4625 və 4740 hadisələri nəyi bildirir? Üçü ardıcıl baş verərsə, bu sizə nə deyə bilər?",
          "4624 uğurlu, 4625 uğursuz girişdir, 4740 isə hesabın bloklanmasıdır. Çoxlu 4625-dən sonra 4740 gəlirsə, hesab çox səhv "
          "parol səbəbindən bloklanıb. Səbəb təxmin cəhdi də ola bilər, köhnə parolu saxlayan bir proqram da. Bundan sonra 4624 "
          "gəlirsə, kimsə nəticədə daxil olub. Bunun kim olduğunu araşdırmaq lazımdır. Yalnız nömrələrə baxıb qərar vermək olmaz, "
          "konteksti də (kim, haradan, hansı cihaz) yoxlamaq lazımdır.",
          ("4624 uğurlu, 4625 uğursuz giriş", "4740 hesabın bloklanması",
           "Ardıcıllıq bir neçə səbəbdən ola bilər", "Qərar üçün kontekst (mənbə, cihaz, istifadəçi) lazımdır")),
        W("w2", "LogonType 2, 3 və 10 nə deməkdir? Admin serverinə LogonType 10 ilə gözlənilməz giriş niyə diqqət tələb edir?",
          "2: kompüterin özündə, klaviatura ilə giriş. 3: şəbəkə üzərindən giriş (məs. paylaşılan qovluğa). 10: uzaqdan iş masası "
          "(RDP). Admin serverinə uzaqdan interaktiv giriş o serveri tam idarə etmək deməkdir. Gözlənilmirsə, kimin, haradan və "
          "niyə girdiyini yoxlamaq lazımdır.",
          ("2: interaktiv (klaviatura)", "3: şəbəkə", "10: RDP (uzaqdan)", "Vacib serverdə RDP tam nəzarət verir")),
    ),
    "linux-logs": (
        W("w1", "\"Failed password\", \"Accepted\" və \"Invalid user\" qeydlərinin fərqini izah edin.",
          "Failed password: mövcud istifadəçi üçün səhv parol yazılıb, giriş uğursuzdur. Accepted: giriş uğurludur (parol və ya "
          "açarla). Invalid user: sistemdə belə istifadəçi yoxdur. Bu, adətən avtomatik skanerlərin standart adları "
          "(admin, test) sınadığını göstərir.",
          ("Failed password: uğursuz cəhd", "Accepted: uğurlu giriş", "Invalid user: mövcud olmayan istifadəçi")),
        W("w2", "İnternetdən bir serverə yüzlərlə uğursuz SSH cəhdi var. Ən vacib yoxlama nədir və nəticədən asılı olaraq nə "
                "edərdiniz?",
          "Ən vacib yoxlama eyni mənbədən uğurlu giriş (Accepted) olub-olmadığıdır. Olmayıbsa, hücum uğursuz qalıb: mənbəni "
          "bloklamaq və qeyd etmək kifayətdir. Olubsa, hesab ələ keçirilmiş ola bilər: dərhal eskalasiya etmək və girişdən sonra "
          "nə edildiyini araşdırmaq lazımdır.",
          ("Uğurlu giriş (Accepted) olubmu?", "Yoxdursa: bloklamaq və qeyd etmək", "Varsa: eskalasiya və sonrakı fəaliyyətin araşdırılması")),
    ),
    "alert-triage": (
        W("w1", "True Positive, False Positive, Benign Positive və Inconclusive-ü öz sözlərinizlə izah edin. Hər birinə bir "
                "gündəlik nümunə yazın.",
          "True Positive: həqiqətən pis bir şey olub (oğru evə girib). False Positive: həyəcan səhvdir, belə bir şey olmayıb "
          "(pişik sensoru işə salıb). Benign Positive: həqiqətən olub, amma icazəli və zərərsizdir (açarı özünüz verdiyiniz usta "
          "gəlib). Inconclusive: məlumat qərar vermək üçün kifayət etmir (kamera işləmir). Bu halda nəyin çatışmadığını yazmaq "
          "lazımdır.",
          ("TP: real zərərli fəaliyyət", "FP: qayda səhvən işləyib", "BP: real, amma icazəli",
           "Inconclusive: sübut kifayət deyil, nəyin çatışmadığı yazılır")),
        W("w2", "İki alertiniz var: biri adi işçinin noutbukunda, biri domain controller-də (bütün hesabları idarə edən serverdə). "
                "Hər ikisi eyni ciddilikdədir. Hansına əvvəl baxardınız və niyə?",
          "Domain controller-ə əvvəl baxardım. O, bütün şirkətin hesablarını idarə edir. Orada bir problem bütün şirkətə təsir "
          "edə bilər, noutbukdakı problem isə adətən bir nəfərə təsir edir. Asset-in vacibliyi prioriteti artırır.",
          ("Domain controller əvvəl", "Asset-in vacibliyi / təsirin miqyası", "Biznes təsiri")),
    ),
    "incident-response": (
        W("w1", "Hadisəyə cavabın 4 mərhələsini sadalayın və hər birini bir cümlə ilə izah edin.",
          "1) Preparation: hadisədən əvvəl alətlər, planlar və təlimlər hazırlanır. 2) Detection & Analysis: hadisə görülür və nə "
          "olduğu anlaşılır. 3) Containment, Eradication & Recovery: yayılması dayandırılır, təhlükə təmizlənir, sistemlər normal "
          "işə qaytarılır. 4) Post-Incident Activity: nəticələrdən dərs çıxarılır və proses yaxşılaşdırılır.",
          ("Hazırlıq", "Aşkarlama və təhlil", "Məhdudlaşdırma, təmizləmə, bərpa", "Dərs çıxarma")),
        W("w2", "Nə vaxt eskalasiya etmək lazımdır, nə vaxt lazım deyil? Hər birinə bir nümunə yazın. Lazımsız eskalasiya niyə "
                "zərərlidir?",
          "Hesab ələ keçirilibsə, zərərli proqram işə düşübsə, məlumat çıxarılıbsa və ya admin hesabından sui-istifadə edilibsə, "
          "eskalasiya lazımdır. Bütün cəhdləri uğursuz qalan bir skan isə adətən eskalasiya tələb etmir: bloklamaq və qeyd etmək "
          "kifayətdir. Lazımsız eskalasiya cavab komandasının məhdud vaxtını alır və həqiqi hadisələri gecikdirə bilər.",
          ("Eskalasiya: kompromis, malware, sızma, imtiyazlı sui-istifadə", "Eskalasiyasız: uğursuz cəhd",
           "Lazımsız eskalasiya resursları boşa xərcləyir")),
    ),
    "mitre-attack": (
        W("w1", "Taktika, texnika və sub-texnikanın fərqini gündəlik həyatdan bir nümunə ilə izah edin.",
          "Taktika məqsəddir: nə əldə etmək istəyir? Texnika həmin məqsədə çatma üsuludur. Sub-texnika isə üsulun konkret "
          "variantıdır. Misal: məqsəd evə girməkdir (taktika). Üsul açardan istifadə etməkdir (texnika). Konkret variant xalçanın "
          "altındakı ehtiyat açarı tapmaqdır (sub-texnika). ATT&CK-da: Credential Access → T1110 Brute Force → T1110.003 Password "
          "Spraying.",
          ("Taktika = məqsəd (niyə)", "Texnika = üsul (necə)", "Sub-texnika = konkret variant", "Uyğun nümunə")),
        W("w2", "SOC analitiki MITRE ATT&CK-dan gündəlik işdə necə istifadə edir? 2–3 yol yazın.",
          "Alertləri ortaq dildə təsnif etmək üçün, məsələn \"bu T1110-dur\". Qaydaların hansı hücum növlərini görə bildiyini, "
          "hansıları görmədiyini (coverage) anlamaq üçün. Araşdırmada həmin texnikanın logda necə göründüyünə və nəyə baxmaq "
          "lazım olduğuna istinad kimi.",
          ("Təsnifat / ortaq dil", "Qayda əhatəsi (coverage)", "Araşdırmanı istiqamətləndirmək")),
    ),
    "detection-engineering": (
        W("w1", "Brute force qaydasında həddi (threshold) çox aşağı və ya çox yüksək qoysaq nə olar? İkisini də izah edin.",
          "Çox aşağı hədd (məs. 2 uğursuz cəhd) demək olar ki, hər səhv parolda alert yaradar: çoxlu yalan həyəcan, alert "
          "yorğunluğu. Çox yüksək hədd (məs. 100 cəhd) səs-küyü azaldar, amma az sayda cəhd edən hücumları qaçırar. Düzgün həddi "
          "test məlumatı üzərində tapmaq lazımdır.",
          ("Aşağı hədd: çox FP / alert fatigue", "Yüksək hədd: hücumlar qaçırılır (FN)", "Test ilə balans tapmaq")),
        W("w2", "Yeni qaydanı real işə buraxmadan əvvəl niyə test etmək lazımdır? Testdə nəyə baxırsınız?",
          "Test olunmamış qayda ya çox səs-küy yaradar, ya da hücumları qaçırar. Testdə cavabı məlum olan məlumat üzərində baxırıq: "
          "neçəsini düz tutdu (TP), neçə yalan həyəcan verdi (FP), neçəsini qaçırdı (FN). Bunlardan precision və recall "
          "hesablanır.",
          ("Səs-küy və ya qaçırma riski", "Etiketlənmiş məlumat", "TP / FP / FN", "Precision və recall")),
    ),
    "false-positives": (
        W("w1", "Qayda 20 alert verib. Onlardan 15-i həqiqi hücumdur, 5-i səhvdir. Həmin dövrdə 5 hücum isə ümumiyyətlə "
                "tutulmayıb. Precision və recall-u hesablayın və nə demək olduğunu izah edin.",
          "TP = 15, FP = 5, FN = 5. Precision = 15 / (15 + 5) = 75%: alertlərin dörddə üçü həqiqidir. Recall = 15 / (15 + 5) = 75%: "
          "hücumların dörddə üçü tutulub, dörddə biri qaçırılıb. Qaçırılan 5 hücum ən təhlükəli hissədir.",
          ("TP=15, FP=5, FN=5", "Precision 75%", "Recall 75%", "FN ən təhlükəlidir")),
        W("w2", "Niyə False Negative False Positive-dən daha təhlükəlidir? Alert fatigue nədir?",
          "False Positive vaxt aparır, amma onu görürsünüz və bağlayırsınız. False Negative-də isə hücum baş verib və heç kim "
          "bilmir: cavab da verilmir. Alert fatigue çox yalan həyəcan səbəbindən analitiklərin yorulması və diqqətlərinin "
          "azalmasıdır. Belə olanda həqiqi alert də \"yenə səhvdir\" deyə qaçırıla bilər.",
          ("FN-də hücum görünmür, cavab verilmir", "FP görünür, vaxt aparır", "Alert fatigue: çox FP diqqəti azaldır")),
    ),
    "evidence-handling": (
        W("w1", "Chain of custody nədir və nə üçün vacibdir? Gündəlik həyatdan bir nümunə yazın.",
          "Chain of custody sübutu kimin, nə vaxt topladığının, yoxladığının və ya geri götürdüyünün ardıcıl, dəyişdirilə bilməyən "
          "qeydidir. O, sübutun etibarlı olduğunu və yolda dəyişdirilmədiyini göstərir. Misal: möhürlənmiş bağlamanın hər "
          "poçt məntəqəsində imza ilə qəbul edilməsi.",
          ("Kim / nə vaxt / nə etdi qeydi", "Dəyişdirilməzlik (hash)", "Etibarlılıq", "Uyğun nümunə")),
        W("w2", "Səhvən əlaqəsiz bir log sətrini sübut kimi topladınız. Nə edərdiniz və niyə onu silmək düzgün deyil?",
          "Sübutu silməzdim. Səbəbini yazaraq geri götürərdim (retract), məsələn \"bu hadisə başqa istifadəçiyə aiddir\". Belə "
          "olanda tarixçə tam qalır və hər kəs nəyin, niyə dəyişdiyini görür. Silmək araşdırmanın etibarlılığını zədələyir.",
          ("Retract, silmək yox", "Səbəb yazılır", "Tarixçə tam qalır")),
    ),
    "reporting": (
        W("w1", "Rəhbərlik üçün yazılan qısa xülasə (executive summary) ilə texniki hissənin fərqi nədir? Xülasədə nələr olmalıdır?",
          "Executive summary texniki olmayan oxucular üçün qısa nəticədir: nə baş verdi, biznesə təsiri nədir, nə qərar və ya "
          "tədbir lazımdır. Orada jarqon və Event ID-lər olmamalıdır. Texniki hissədə isə detallar, vaxt xətti, sübutlar və MITRE "
          "əlaqələri olur.",
          ("Xülasə texniki olmayan oxucu üçündür", "Nə oldu / təsir / nə etməli", "Jarqonsuz", "Detallar texniki hissədədir")),
        W("w2", "\"Təhlükəsizliyi artırın\" tövsiyəsini konkret və icra edilə bilən 2 tövsiyəyə çevirin.",
          "Nümunə: \"j.smith hesabının parolunu bu gün sıfırlayın və iki addımlı təsdiqi (MFA) aktivləşdirin.\" \"WS-014 "
          "kompüterini şəbəkədən ayırın və zərərli proqram yoxlaması tamamlanana qədər qoşmayın.\" Hər tövsiyədə konkret obyekt "
          "(hesab, kompüter), konkret hərəkət və mümkünsə müddət var.",
          ("Konkret obyekt (hesab/host)", "Konkret hərəkət", "Müddət və ya məsul şəxs")),
    ),
}
