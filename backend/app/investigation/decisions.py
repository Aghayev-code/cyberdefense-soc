"""Decision simulator: investigative decision points with immediate *process* feedback.

Decision points are tied to the playbook family of the alert's detection rule (public information), never to the
hidden ground truth of the simulated activity. Feedback therefore judges the investigative step itself (is it the
right thing to check now, what it shows, what it leaves open) and never reveals the classification: that is
evaluated only after the investigation is submitted.

Options are structured choices, so a decision is scored by the option picked, not by matching free text.
Quality: best = 2 points, acceptable = 1, poor = 0. A hint taken before answering removes one point
(the minimum is 0) and is recorded.
"""
from __future__ import annotations

from dataclasses import dataclass

QUALITY_POINTS = {"best": 2, "acceptable": 1, "poor": 0}
HINT_COST = 1
STAGES = {"first_step": "First step", "scope": "Scope and confirm", "before_deciding": "Before you decide"}
ASSESSMENT = {"best": "appropriate", "acceptable": "partly_appropriate", "poor": "not_appropriate"}


@dataclass(frozen=True)
class Option:
    id: str
    text: str
    quality: str            # best | acceptable | poor
    why_az: str             # is this step appropriate, and why
    consequence_az: str     # what happens if you work this way


@dataclass(frozen=True)
class Decision:
    id: str
    stage: str
    prompt: str
    options: tuple[Option, ...]
    evidence_az: str        # what evidence this step should produce
    missing_az: str         # what is still unknown after it
    next_az: str            # the sensible next step
    hint_az: str


def _o(i, text, q, why, cons):
    return Option(i, text, q, why, cons)


# ---------------------------------------------------------------- shared closing decision

def _before_deciding(prefix: str, specific_best: str, specific_why: str) -> Decision:
    return Decision(
        f"{prefix}-3", "before_deciding",
        "You have looked at the alert events and some context. What do you do before choosing a classification?",
        (
            _o("a", specific_best, "best",
               specific_why + " Qərar bir göstəriciyə yox, bir-birini təsdiqləyən bir neçə fakta söykənməlidir.",
               "Qərarınız yoxlanmış faktlara əsaslanır; rəhbər onu oxuyanda hər iddianın arxasında sübut görür."),
            _o("b", "Classify now based on the alert severity and the rule title.", "poor",
               "Alertin ciddiliyi və qaydanın adı yalnız qaydanın nəyi axtardığını deyir, faktiki nə baş verdiyini yox. "
               "Eyni qayda həm zərərli, həm də icazəli fəaliyyətdə işə düşə bilər.",
               "Tək göstəriciyə əsaslanan qərar ya yalan həyəcanı insident edir, ya da real hücumu bağlayır."),
            _o("c", "Escalate to Tier 2 straight away so that someone more senior decides.", "acceptable",
               "Eskalasiya bəzən doğrudur, amma əlinizdəki faktları toplamadan ötürmək Tier 2-nin işini artırır. "
               "Ötürürsünüzsə belə, nəyi yoxladığınızı və nəyin açıq qaldığını yazmalısınız.",
               "Tier 2 eyni yoxlamaları sıfırdan edir, vaxt itir; həqiqətən təcili hal varsa, əsaslandırma olmadan prioritet də aşağı düşə bilər."),
            _o("d", "Close the alert as a false positive because nothing else looks wrong at first glance.", "poor",
               "\"İlk baxışda\" yoxlama deyil. Bağlamaq üçün də sübut lazımdır: niyə zərərsiz olduğunu göstərən fakt.",
               "Real hücum bağlanmış alertin arxasında gizli qalır; sonradan aşkarlansa, qərarın əsassız olduğu görünəcək."),
        ),
        "Yazılı tapıntılar (Findings), hər birinə bağlanmış sübut, və təsdiqlənməmiş fərziyyələrin siyahısı.",
        "Hansı fərziyyəni hələ yoxlamamısınız? Onu açıq şəkildə qeyd edin: bu, \"Inconclusive\" ilə \"təsdiqləndi\" arasındakı fərqdir.",
        "Tapıntılarınızı sübutlarla birləşdirin, sonra 8 hissəli nəticəni yazın və qərar verin.",
        "Bir alertin ciddiliyi \"nə baş verib\" sualına cavab deyil. Hansı faktlar sizin qərarınızı başqa bir analitikə sübut edərdi?",
    )


# ---------------------------------------------------------------- families

AUTH = (
    Decision(
        "auth-1", "first_step", "Many failed logons were detected. What do you check first?",
        (
            _o("a", "Whether any logon for the targeted account(s) from the same source succeeded after the failures.", "best",
               "Ən vacib sual budur: cəhdlər uğursuz qalıbmı, yoxsa kimsə daxil olub? Uğurlu giriş varsa, hadisənin ciddiliyi tamamilə dəyişir.",
               "Ən böyük riski (hesabın ələ keçirilməsi) ilk dəqiqələrdə yoxlamış olursunuz."),
            _o("b", "Look up the source IP address in threat intelligence.", "acceptable",
               "Faydalıdır, amma reputasiya yalnız ünvan haqqında məlumat verir. Reputasiyası təmiz olan ünvan da hücum edə bilər, pis olan da uğursuz qala bilər.",
               "Mənbə haqqında kontekst alırsınız, amma əsas sual (giriş uğurlu olubmu) hələ açıqdır."),
            _o("c", "Reset the user's password immediately.", "poor",
               "Bu cavab tədbiridir, araşdırma addımı deyil və Junior analitikin səlahiyyəti olmaya bilər. Nə baş verdiyini bilmədən tədbir görmək izləri də korlaya bilər.",
               "İstifadəçi işdən kənarda qalır, hücum isə başqa hesabla davam edə bilər; nə baş verdiyi bilinmir."),
            _o("d", "Count the failures to see if the number is high.", "poor",
               "Say qaydanın özünün artıq etdiyi işdir. Sayın çox olması nə uğurlu girişi, nə də niyyəti göstərir.",
               "Vaxt keçir, amma alertdən artıq heç nə öyrənmirsiniz."),
        ),
        "Uğurlu giriş hadisəsi (Windows 4624 / Linux \"Accepted\") və ya onun olmadığını göstərən axtarış nəticəsi.",
        "Mənbə daxili, yoxsa xaricidir? Hədəf bir hesabdır, yoxsa çox hesab (password spraying)?",
        "Mənbə ünvanını aktiv inventarında və istifadəçinin adi iş stansiyası ilə müqayisə edin.",
        "Uğursuz cəhdlərin özü normaldır (insanlar parolu səhv yazır). Hansı hadisə onları təhlükəli edərdi?",
    ),
    Decision(
        "auth-2", "scope", "How do you find out whether this is one user mistyping or an attack?",
        (
            _o("a", "Compare the source with the user's assigned workstation and check how many different accounts the source tried.", "best",
               "Bir mənbədən bir hesab, istifadəçinin öz kompüterindən: çox vaxt səhv parol. Bir mənbədən çox hesab və ya tanış olmayan cihaz: hücum əlaməti. Bu iki yoxlama fərqi göstərir.",
               "Ehtimalları faktla ayırırsınız və qərarınızı sübutla əsaslandıra bilirsiniz."),
            _o("b", "Ask the user by email whether they forgot their password.", "acceptable",
               "Faydalı ola bilər, amma istifadəçinin cavabı yeganə sübut ola bilməz; hesab ələ keçirilibsə, cavab verən istifadəçi olmaya da bilər. Əvvəl loglara baxın.",
               "Məlumat gec gəlir və təsdiqlənməlidir; araşdırma ləngiyir."),
            _o("c", "Assume an attack because the alert fired.", "poor",
               "Alert yalnız bir şərtin ödəndiyini göstərir. Fərziyyəni yoxlamadan qəbul etmək səhv nəticəyə aparır.",
               "Yalan həyəcan insidentə çevrilir və komanda boş yerə məşğul olur."),
            _o("d", "Check whether the same source shows up in other alerts or log sources.", "acceptable",
               "Yaxşı pivotdur: mənbənin başqa yerdə də aktiv olması əhəmiyyətlidir. Amma əvvəl hesab və cihaz müqayisəsi əsas suala daha birbaşa cavab verir.",
               "Daha geniş mənzərə görürsünüz, amma əsas fərqi hələ müəyyən etməmisiniz."),
        ),
        "Identity kontekstində istifadəçinin əsas cihazı, mənbə ünvanın aktiv qeydi və mənbədən sınanan hesabların siyahısı.",
        "Uğurlu giriş olubsa, sonra hesab nə edib? Bu hələ yoxlanmalıdır.",
        "Uğurlu giriş varsa, ondan sonrakı fəaliyyəti (proses, şəbəkə, giriş edilən sistemlər) zaman xəttində izləyin.",
        "\"Bir nəfər səhv edir\" və \"kimsə hücum edir\" fərqli izlər qoyur. Mənbə və hədəf hesabların sayına baxın.",
    ),
    _before_deciding("auth", "Write down what you confirmed (success or not, source, accounts tried) and link the log events to those findings.",
                     "Uğurlu girişin olub-olmaması və mənbənin kimliyi qərarın əsasıdır."),
)

POWERSHELL = (
    Decision(
        "ps-1", "first_step", "PowerShell ran with parameters the rule flags as suspicious. What do you check first?",
        (
            _o("a", "The full command line and the parent process that started PowerShell.", "best",
               "Komanda sətri nə edildiyini, valideyn proses isə onu nəyin başlatdığını göstərir. Məsələn, Office proqramının PowerShell açması ilə admin alətinin açması çox fərqlidir.",
               "Fəaliyyətin mahiyyətini birbaşa görürsünüz; sonrakı addımlar bu faktlara əsaslanır."),
            _o("b", "Look up the host in the asset inventory.", "acceptable",
               "Kontekst vacibdir (server, yoxsa iş stansiyası?), amma əvvəl prosesin özünə baxmaq lazımdır.",
               "Cihazı tanıyırsınız, amma nə işlədildiyini hələ bilmirsiniz."),
            _o("c", "Isolate the host from the network.", "poor",
               "Bu, cavab tədbiridir və araşdırmadan əvvəl görülməməlidir; həm də Junior analitikin qərarı deyil. Fəaliyyət icazəli ola bilər.",
               "İcazəli iş dayanır, biznes zərər görür; nə baş verdiyi isə hələ bilinmir."),
            _o("d", "Decode the command and run it in a test machine to see what it does.", "poor",
               "Şübhəli kodu icra etmək olmaz, test mühitində belə. Analitik komandanı oxuyur və təhlil edir, işlətmir.",
               "Zərərli kod işə düşə bilər; təhlükəsizlik qaydası pozulur."),
        ),
        "Proses yaradılması hadisəsi (4688/Sysmon 1): komanda sətri, valideyn proses, istifadəçi.",
        "Bu istifadəçi və cihaz üçün belə iş adidirmi? Dəyişiklik bileti (change ticket) varmı?",
        "İstifadəçinin rolunu (Identity) və cihazın funksiyasını (Asset) yoxlayın, sonra eyni vaxtda şəbəkə fəaliyyətinə baxın.",
        "PowerShell özü zərərli deyil: adminlər onu hər gün işlədir. Sualı \"PowerShell işləyibmi\" yox, \"kim, nə üçün, nəyin içindən\" kimi qoyun.",
    ),
    Decision(
        "ps-2", "scope", "How do you tell administrative work from malicious use?",
        (
            _o("a", "Check the user's role, the host's function and whether the activity matches a documented change or maintenance window.", "best",
               "İcazəli inzibati iş adətən sənədləşdirilir: admin hesabı, server, planlı vaxt, bilet. Bunların olub-olmaması ən güclü ayırıcıdır.",
               "Qərarınız \"görünür\" deyil, \"təsdiqlənib\" sözünə əsaslanır."),
            _o("b", "Check for network connections from the same host right after the PowerShell start.", "acceptable",
               "Yaxşı pivotdur: dərhal sonra yeni xarici bağlantı şübhəni artırır. Amma bağlantı tək başına icazəli yeniləmə də ola bilər; rol və bilet yoxlanmalıdır.",
               "Əlavə sübut tapırsınız, amma kontekst hələ tam deyil."),
            _o("c", "Decide from whether the command is encoded (Base64) or not.", "poor",
               "Kodlaşdırma şübhəli əlamətdir, amma bəzi idarəetmə alətləri də kodlaşdırılmış komanda işlədir. Tək göstərici qərar üçün kifayət deyil.",
               "Tək əlamətə əsaslanan qərar ya yalan həyəcan, ya da buraxılmış hücum ilə nəticələnə bilər."),
            _o("d", "Search for the same command on other hosts.", "acceptable",
               "Əhatə dairəsini göstərir: eyni komanda bir neçə serverdə planlı vaxtda işləyirsə, bu inzibati iş ola bilər; bir iş stansiyasında gözlənilmədən işləyirsə, fərqlidir. Amma bu kontekstlə birlikdə şərh olunmalıdır.",
               "Miqyası görürsünüz; şərh üçün yenə rol və bilet lazımdır."),
        ),
        "İstifadəçinin Identity qeydi (rol, imtiyaz), cihazın Asset qeydi, dəyişiklik bileti və ya onun olmaması.",
        "Komandanın nə etdiyi tam aydındırmı? Qeyri-müəyyən qalan hissəni qeyd edin.",
        "Tapdıqlarınızı \"Findings\" bölməsində yazın və hər sübutu uyğun tapıntıya bağlayın.",
        "Gündəlik həyatdan: gecə saat 3-də binaya açarla girən adam həm gözətçi, həm də oğru ola bilər. Fərqi onun kim olduğu və növbə cədvəli göstərir.",
    ),
    _before_deciding("ps", "Summarise who ran it, from what parent, on which host, and whether it was authorised, with evidence for each point.",
                     "Kim, nəyin içindən, hansı cihazda və icazəli olub-olmadığı: dördü də sübutla göstərilməlidir."),
)

PRIVILEGED = (
    Decision(
        "priv-1", "first_step", "A privileged action was detected (group change, log cleared or similar). What do you check first?",
        (
            _o("a", "Which account performed the action, from which host, and exactly what changed.", "best",
               "İmtiyazlı hərəkətdə ilk sual \"kim, haradan, nəyi dəyişdi\"dir. Məsələn, kimsə öz hesabını admin qrupuna əlavə edibsə, bu çox fərqli işarədir.",
               "Hadisənin təsirini və aktoru dəqiq bilirsiniz."),
            _o("b", "Check whether the account is a known administrator in the identity directory.", "acceptable",
               "Vacibdir, amma admin hesabının özü də sui-istifadə oluna bilər. Əvvəl dəqiq nə edildiyinə baxın.",
               "Rol məlumdur, amma hərəkətin özü hələ qiymətləndirilməyib."),
            _o("c", "Remove the account from the privileged group.", "poor",
               "Bu tədbirdir və icazəli dəyişikliyi pozar; həm də Junior analitik bunu öz başına etmir.",
               "Ola bilsin ki, planlı iş dayanır; hadisənin özü isə hələ anlaşılmayıb."),
            _o("d", "Wait to see if more alerts follow.", "poor",
               "İmtiyazlı hesablar ən yüksək riskə malikdir; gözləmək hücumçuya vaxt verir.",
               "Real sui-istifadə varsa, zərər böyüyür."),
        ),
        "Hadisə (məs. 4728/4732 qrupa əlavə, 1102 log silinməsi): aktor hesab, hədəf, cihaz, vaxt.",
        "Bu dəyişiklik təsdiq edilmiş bir prosesin hissəsidirmi? Vaxt adi iş saatıdırmı?",
        "Aktorun bu hərəkətdən əvvəl və sonra nə etdiyini zaman xəttində izləyin.",
        "İmtiyazlı hərəkətdə üç sual: kim etdi, nəyi dəyişdi, buna icazə var idimi?",
    ),
    Decision(
        "priv-2", "scope", "What best shows whether the privileged activity was legitimate?",
        (
            _o("a", "Activity before and after: how the account logged on, what else it changed, and whether it matches a documented task.", "best",
               "Bir hərəkət tək başına az şey deyir; ardıcıllıq (qeyri-adi giriş → qrup dəyişikliyi → log silinməsi) niyyəti göstərir.",
               "Hadisəni hekayə kimi görürsünüz və qərarınız ardıcıllığa əsaslanır."),
            _o("b", "The time of day only.", "poor",
               "İş saatından kənar vaxt şübhəni artırır, amma adminlər gecə də planlı iş görür. Tək göstərici kifayət deyil.",
               "Yanlış nəticəyə gəlmək riski yüksəkdir."),
            _o("c", "Whether the account logged on from its usual admin workstation.", "acceptable",
               "Yaxşı göstəricidir: adi cihazdan olmayan imtiyazlı giriş şübhəlidir. Amma bütün ardıcıllığı görmədən tam deyil.",
               "Bir vacib faktı təsdiqləyirsiniz; mənzərə hələ natamamdır."),
            _o("d", "How many privileged alerts the account had in the past month.", "acceptable",
               "Tarixçə kontekst verir, amma keçmişdə alertin olmaması bu hərəkətin icazəli olduğunu sübut etmir.",
               "Faydalı fon məlumatı, amma əsas sual açıq qalır."),
        ),
        "Aktorun giriş hadisəsi, sonrakı dəyişikliklər və sənədləşdirilmiş tapşırığın olub-olmaması.",
        "Dəyişiklik geri qaytarılıbmı? Başqa hesablar da təsirlənibmi?",
        "Tapıntıları yazın; imtiyazlı hesablarla bağlı açıq sual qalırsa, bunu eskalasiya əsaslandırmasında qeyd edin.",
        "Bir fotoya yox, filmə baxın: hərəkətdən əvvəl və sonra nə olub?",
    ),
    _before_deciding("priv", "List each privileged change with its actor, host and time, and state whether you found an authorisation for it.",
                     "İmtiyazlı dəyişiklikdə icazənin olub-olmaması qərarın mərkəzidir."),
)

OUTBOUND = (
    Decision(
        "net-1", "first_step", "A host made unusual outbound connections. What do you check first?",
        (
            _o("a", "The timing pattern of the connections and the destination (address, domain, reputation).", "best",
               "Bərabər fasilələrlə təkrarlanan qısa bağlantılar (beaconing) avtomatik proqram əlamətidir; təyinat isə onun kimə \"zəng etdiyini\" göstərir.",
               "Davranışın xarakterini və təyinatı birlikdə görürsünüz."),
            _o("b", "Block the destination on the firewall.", "poor",
               "Bu tədbirdir və araşdırmadan əvvəl görülməməlidir. Təyinat icazəli xidmət ola bilər.",
               "İcazəli xidmət pozula bilər; hansı prosesin bağlantı qurduğu isə bilinmir."),
            _o("c", "Check which process on the host created the connections.", "acceptable",
               "Çox faydalıdır, amma əvvəl bağlantıların özünün qeyri-adi olduğunu təsdiqləmək lazımdır.",
               "Mənbə prosesi bilirsiniz, amma bağlantının niyə şübhəli olduğu hələ izah olunmayıb."),
            _o("d", "Check the total bytes sent only.", "acceptable",
               "Həcm vacibdir (məlumat çıxarılması), amma idarəetmə trafiki (C2) çox vaxt az həcmlidir. Tək göstərici deyil.",
               "Bir əlaməti yoxlayırsınız, amma əsas davranış nümunəsini buraxa bilərsiniz."),
        ),
        "Firewall/proxy qeydləri: bağlantı vaxtları, təyinat, port, həcm; təyinatın Threat Intel nəticəsi.",
        "Bağlantını hansı proses qurub? Bu cihazda belə trafik adidirmi?",
        "Eyni cihazda bağlantılardan əvvəl işə düşmüş prosesləri və istifadəçi fəaliyyətini yoxlayın.",
        "Hər 60 saniyədən bir eyni ünvana gedən qısa bağlantı insan davranışına bənzəyirmi?",
    ),
    Decision(
        "net-2", "scope", "How do you confirm whether the traffic is from legitimate software?",
        (
            _o("a", "Correlate the connections with the process that made them and with what started that process.", "best",
               "Bağlantını proseslə, prosesi isə başladanla əlaqələndirmək zəncirin tamamını göstərir: icazəli yeniləmə xidməti, yoxsa yükləmələr qovluğundan başlayan naməlum fayl?",
               "Trafikin mənbəyini sübutla göstərirsiniz."),
            _o("b", "Trust the destination because it uses HTTPS on port 443.", "poor",
               "Zərərli proqramlar da 443/HTTPS işlədir, məhz diqqəti çəkməmək üçün. Port təhlükəsizlik sübutu deyil.",
               "Real C2 trafiki diqqətdən yayınır."),
            _o("c", "Check whether other hosts talk to the same destination.", "acceptable",
               "Faydalıdır: çox cihaz eyni ünvana gedirsə, bu ümumi xidmət ola bilər, ya da yayılmanı göstərə bilər. Şərh üçün proses məlumatı lazımdır.",
               "Miqyası görürsünüz, amma səbəbi hələ bilmirsiniz."),
            _o("d", "Look up the destination domain's age and registration in threat intelligence.", "acceptable",
               "Yeni qeydiyyatdan keçmiş domen şübhə əlamətidir və faydalı kontekstdir, amma tək başına sübut deyil.",
               "Əlavə əlamət alırsınız; mənbə proses hələ müəyyən deyil."),
        ),
        "Proses yaradılması hadisəsi, bağlantı qeydləri və onları birləşdirən vaxt/cihaz əlaqəsi.",
        "Proses başqa nə edib (fayl yazma, digər bağlantılar)?",
        "Korrelyasiya panelində bu cihaz üçün əlaqəli hadisələri tapın və mənalı olanları işarələyin.",
        "Bağlantı \"nəyə\" gedir sualından sonra \"kim göndərir\" sualını verin.",
    ),
    _before_deciding("net", "Connect destination, timing pattern and the originating process into findings backed by evidence.",
                     "Təyinat, zaman nümunəsi və mənbə proses birlikdə mənzərəni verir."),
)

DATA = (
    Decision(
        "data-1", "first_step", "A host sent an unusually large amount of data. What do you check first?",
        (
            _o("a", "Where the data went, how it compares with this host's normal volume, and which account/process sent it.", "best",
               "Həcm yalnız müqayisədə mənalıdır. Təyinat (daxili backup serveri, yoxsa naməlum xarici ünvan?) və göndərən kim olduğu əsas suallardır.",
               "Qeyri-adiliyi ölçürsünüz və təyinatı bilirsiniz."),
            _o("b", "Look only at the size: if it is above 1 GB it is exfiltration.", "poor",
               "Sabit hədd kontekst nəzərə almır: backup, yeniləmə və ya böyük layihə faylı da çox həcm yarada bilər.",
               "Ya icazəli işi insident sayırsınız, ya da kiçik həcmli sızmanı buraxırsınız."),
            _o("c", "Ask the user what they were uploading.", "acceptable",
               "Faydalı ola bilər, amma əvvəl loglardan nə baş verdiyini müəyyən edin; istifadəçinin cavabı təsdiqlənməlidir.",
               "Məlumat alırsınız, amma sübut deyil."),
            _o("d", "Disable the user account.", "poor",
               "Bu tədbirdir; araşdırma olmadan və Junior analitik tərəfindən görülməməlidir.",
               "İcazəli iş dayana bilər; faktlar isə hələ toplanmayıb."),
        ),
        "Firewall/proxy qeydləri: təyinat, həcm, vaxt; cihazın adi həcmi ilə müqayisə; göndərən istifadəçi/proses.",
        "Təyinat təşkilata məxsusdurmu (bulud, backup)? Hansı məlumat göndərilib?",
        "Göndərişdən əvvəl cihazda fayl arxivləşdirmə və ya qeyri-adi giriş olub-olmadığını yoxlayın.",
        "\"Çox\" sözü yalnız \"adi\" ilə müqayisədə mənalıdır. Bu cihaz adətən nə qədər göndərir?",
    ),
    Decision(
        "data-2", "scope", "What would most strengthen or weaken an exfiltration hypothesis?",
        (
            _o("a", "What happened before the transfer: unusual logons, archive creation, access to sensitive shares.", "best",
               "Məlumat oğurluğu adətən hazırlıqla gəlir: giriş, toplama, sıxışdırma, göndərmə. Bu addımların olub-olmaması fərziyyəni gücləndirir və ya zəiflədir.",
               "Göndərişi bütöv hadisə zəncirinin içində görürsünüz."),
            _o("b", "Whether the destination is a known business service (cloud storage, backup) used by this team.", "acceptable",
               "Vacib kontekstdir. Amma icazəli bulud xidməti də sızma üçün istifadə edilə bilər, ona görə hesab və vaxt da yoxlanmalıdır.",
               "Təyinatı anlayırsınız; kimin və niyə göndərdiyi hələ açıqdır."),
            _o("c", "The destination country only.", "poor",
               "Ölkə tək başına çox az şey deyir: qanuni xidmətlər hər yerdə yerləşir, hücumçular isə yerli serverlər də işlədir.",
               "Yanlış etibar və ya yanlış şübhə yaranır."),
            _o("d", "Whether the transfer happened outside business hours.", "acceptable",
               "Bir əlamətdir, amma planlı backup-lar da gecə işləyir. Digər faktlarla birlikdə qiymətləndirin.",
               "Kontekst əlavə edirsiniz, amma qərar üçün kifayət deyil."),
        ),
        "Göndərişdən əvvəlki giriş və fayl fəaliyyəti, təyinatın biznes istifadəsi barədə kontekst.",
        "Hansı məlumatın göndərildiyi loglardan görünürmü? Görünmürsə, bunu açıq qeyd edin.",
        "Tapıntıları yazın; həssas məlumat ehtimalı varsa, bunu eskalasiya əsaslandırmasında göstərin.",
        "Gündəlik nümunə: anbardan çıxan böyük yük maşını özü-özlüyündə oğurluq deyil, amma qapı gecə sındırılıbsa, fərqlidir.",
    ),
    _before_deciding("data", "Record destination, volume against baseline and the preparatory activity you did or did not find, each with evidence.",
                     "Həcm, təyinat və hazırlıq addımlarının olub-olmaması birlikdə qiymətləndirilməlidir."),
)

LOCKOUTS = (
    Decision(
        "lock-1", "first_step", "Several accounts were locked out. What do you check first?",
        (
            _o("a", "Which accounts were locked, from which source the bad passwords came, and whether it is one source or many.", "best",
               "Bloklanmanın mənbəyi əsas sualdır: bir serverdən gələn köhnə parollu xidmət hesabı ilə çox hesaba qarşı hücum fərqli görünür.",
               "Səbəbi tapmağa ən qısa yoldan gedirsiniz."),
            _o("b", "Unlock the accounts so users can work.", "poor",
               "Səbəb bilinmədən açmaq bloklanmanı təkrarlayır və ya hücumun davam etməsinə imkan verir. Həm də bu Junior analitikin işi deyil.",
               "Problem təkrarlanır; izlər qarışır."),
            _o("c", "Check whether the locked accounts are service accounts.", "acceptable",
               "Vacib kontekstdir: xidmət hesablarının bloklanması çox vaxt köhnəlmiş parolla bağlıdır. Amma əvvəl mənbəni müəyyən edin.",
               "Hesab növü məlumdur, amma səbəb hələ təsdiqlənməyib."),
            _o("d", "Treat it as password spraying because many accounts are affected.", "poor",
               "Çox hesabın bloklanması həm hücum, həm də konfiqurasiya xətası ola bilər. Yoxlamadan nəticə çıxarmaq olmaz.",
               "Yanlış qərar boş yerə insident yaradır və ya real səbəbi gizlədir."),
        ),
        "Bloklanma (4740) və uğursuz giriş (4625/4771) hadisələri: hesab, çağıran cihaz (caller computer), mənbə ünvan.",
        "Mənbə cihazda bu hesabları işlədən xidmət və ya planlı tapşırıq varmı? Yaxınlarda parol dəyişibmi?",
        "Mənbə cihazı Asset inventarında, hesabları Identity qeydində yoxlayın.",
        "Bloklanma nəticədir, səbəb deyil. Səhv parolları kim göndərir?",
    ),
    Decision(
        "lock-2", "scope", "How do you distinguish a misconfiguration from an attack?",
        (
            _o("a", "Check whether the failures come at a fixed interval from a known server and match a recent password change.", "best",
               "Konfiqurasiya xətası mexaniki görünür: eyni serverdən, bərabər fasilə ilə, parol dəyişikliyindən sonra. Hücum isə adətən çox hesabı, fərqli mənbələri və ya naməlum cihazı əhatə edir.",
               "Səbəbi sübutla göstərirsiniz və düzgün komandaya yönəldə bilirsiniz."),
            _o("b", "Check threat intelligence for the source address.", "acceptable",
               "Mənbə xaricidirsə faydalıdır; daxili server üçün isə az şey deyir. Kontekstlə birlikdə işlədin.",
               "Əlavə məlumat alırsınız, əsas ayırıcı isə hələ yoxlanmayıb."),
            _o("c", "Ask the help desk whether users reported problems.", "acceptable",
               "Faydalı kontekstdir, amma istifadəçilərin şikayət etməməsi səbəbi göstərmir.",
               "Kontekst var, sübut hələ yoxdur."),
            _o("d", "Close it because lockouts happen every day.", "poor",
               "Gündəlik olması onu zərərsiz etmir. Səbəbi bilmədən bağlamaq real hücumu gizlədə bilər.",
               "Davam edən hücum diqqətdən kənarda qalır."),
        ),
        "Uğursuz cəhdlərin vaxt nümunəsi, mənbə cihaz, parol dəyişikliyi vaxtı (varsa).",
        "Problem həll olunmasa davam edəcəkmi? Hansı komanda düzəliş etməlidir?",
        "Tapıntıları yazın və nəticədə tövsiyə olunan növbəti addımı (məs. sahibinə xəbər vermək) göstərin.",
        "Saat kimi dəqiq təkrarlanan səhv parol insandan gəlirmi, yoxsa proqramdan?",
    ),
    _before_deciding("lock", "Record the locked accounts, the source sending bad passwords and the pattern you observed, each with evidence.",
                     "Bloklanmanın mənbəyi və nümunəsi qərarın əsasıdır."),
)

WEB = (
    Decision(
        "web-1", "first_step", "A web server received unusual requests. What do you check first?",
        (
            _o("a", "The request paths and the HTTP status codes the server returned.", "best",
               "Yollar hücumçunun nəyi sınadığını (path traversal, injection), status kodları isə serverin necə cavab verdiyini göstərir. 404/403 rədd, 200 isə uğur ola bilər.",
               "Həm cəhdin növünü, həm də nəticəsini bilirsiniz."),
            _o("b", "Block the source IP.", "poor",
               "Tədbir araşdırmadan əvvəl gəlmir; həm də skanerlər tez-tez ünvan dəyişir. Əvvəl nəticəni bilmək lazımdır.",
               "Bir ünvan bloklanır, amma cəhdin uğurlu olub-olmadığı bilinmir."),
            _o("c", "Look up the source IP reputation.", "acceptable",
               "Faydalı kontekstdir (məlum skaner?), amma əsas sual serverin necə cavab verdiyidir.",
               "Mənbəni tanıyırsınız, nəticə isə hələ yoxlanmayıb."),
            _o("d", "Count how many requests were sent.", "poor",
               "Say aktivliyi göstərir, uğuru yox. Bir uğurlu sorğu min uğursuzdan daha vacibdir.",
               "Ən vacib detal (uğur) diqqətdən kənarda qalır."),
        ),
        "Veb sorğu qeydləri: yol, metod, status kodu, cavab ölçüsü, user-agent.",
        "Uğurlu (200) cavab alan şübhəli sorğu varmı? Cavab ölçüsü qeyri-adidirmi?",
        "Şübhəli uğurlu sorğu varsa, server tərəfində ondan sonra baş verənlərə baxın.",
        "Qapını döymək ilə qapının açılması fərqlidir. Server hansı sorğulara \"bəli\" deyib?",
    ),
    Decision(
        "web-2", "scope", "How do you decide whether the probing had any effect?",
        (
            _o("a", "Look for successful responses to attack-like requests and for activity on the server afterwards.", "best",
               "Təsir ancaq uğurlu cavab və ondan sonrakı server fəaliyyəti (yeni proses, fayl, bağlantı) ilə görünür.",
               "Təsirin olub-olmadığını sübutla göstərirsiniz."),
            _o("b", "Assume no impact because most requests returned 404.", "acceptable",
               "Əksəriyyətin 404 olması yaxşı işarədir, amma \"əksəriyyət\" \"hamısı\" deyil. Bir-iki uğurlu sorğu da yoxlanmalıdır.",
               "Çox güman doğru nəticə, amma tam yoxlanmamış."),
            _o("c", "Check whether the user-agent is a known scanner.", "acceptable",
               "Kontekst verir, amma user-agent asanlıqla saxtalaşdırılır. Təsiri göstərmir.",
               "Kimin göndərdiyi barədə ehtimal var; təsir hələ açıqdır."),
            _o("d", "Rely on the web application firewall having blocked everything.", "poor",
               "WAF-ın bloklaması loglarda görünməlidir; fərziyyə sübut deyil.",
               "Uğurlu hücum diqqətdən kənarda qala bilər."),
        ),
        "Status kodları üzrə bölgü, uğurlu şübhəli sorğular (varsa) və server tərəfi fəaliyyət.",
        "Tətbiqdə bu sorğulara həssas zəiflik varmı? Bu, sahibindən soruşulmalı ola bilər.",
        "Tapıntıları yazın; uğurlu sorğu yoxdursa, bunun hansı sübutla göstərildiyini qeyd edin.",
        "Status kodları serverin cavabıdır: 200, 403 və 404 nə deməkdir?",
    ),
    _before_deciding("web", "Write what was attempted, what the server answered and whether anything happened afterwards, linking the requests as evidence.",
                     "Cəhdin növü, serverin cavabı və sonrakı fəaliyyət qərarın əsasıdır."),
)

FILE = (
    Decision(
        "file-1", "first_step", "An executable started from a user's Downloads folder. What do you check first?",
        (
            _o("a", "The file's hash in threat intelligence, its name/path, and the process that launched it.", "best",
               "Hash faylın \"barmaq izidir\": məlum zərərli və ya məlum təmiz olduğu yoxlanıla bilər. Başladan proses (brauzer, e-poçt, istifadəçi) isə necə gəldiyini göstərir.",
               "Fayl haqqında ən güclü faktları dərhal əldə edirsiniz."),
            _o("b", "Run the file in a sandbox yourself.", "poor",
               "Bu platformada və Junior rolda faylı icra etmək olmaz. Analiz hash, metadata və loglarla aparılır.",
               "Təhlükəsizlik qaydası pozulur; zərərli kod işləyə bilər."),
            _o("c", "Delete the file from the host.", "poor",
               "Sübutu məhv edir və təsiri aradan qaldırmır (fayl artıq işləyib). Bu tədbir də Junior analitikin qərarı deyil.",
               "Araşdırma üçün lazım olan sübut itir."),
            _o("d", "Check whether the file name looks like a known program.", "acceptable",
               "Ad asanlıqla saxtalaşdırılır (məs. \"invoice.pdf.exe\"), amma qəribə ad faydalı əlamətdir. Hash daha etibarlıdır.",
               "Əlamət var, amma sübut zəifdir."),
        ),
        "Proses hadisəsi: yol, hash, valideyn proses, istifadəçi; hash-in Threat Intel nəticəsi.",
        "Fayl işləyəndən sonra nə edib (şəbəkə bağlantısı, yeni proseslər, fayl yazma)?",
        "Eyni cihazda faylın başlamasından sonrakı hadisələri zaman xəttində izləyin.",
        "Fayl adı geyimdir, hash isə barmaq izi. Hansına daha çox güvənərdiniz?",
    ),
    Decision(
        "file-2", "scope", "What tells you whether the file did anything harmful?",
        (
            _o("a", "What the process did after it started: child processes, network connections, files written.", "best",
               "Davranış ən birbaşa sübutdur: icazəsiz bağlantı və ya şübhəli alt proses təhlükəni göstərir; heç bir şeyin olmaması da qeyd edilməlidir.",
               "Təsiri faktlarla qiymətləndirirsiniz."),
            _o("b", "Whether other hosts have the same hash.", "acceptable",
               "Yayılmanı göstərir və vacibdir; amma bu cihazdakı təsiri izah etmir.",
               "Miqyas aydınlaşır, təsir hələ açıqdır."),
            _o("c", "Whether the user says they downloaded it on purpose.", "acceptable",
               "Kontekst verir, amma istifadəçi zərərli faylı bilmədən də yükləyə bilər; niyyət təhlükəsizliyi sübut etmir.",
               "Məlumat var, sübut deyil."),
            _o("d", "Trust it because the threat intel lookup found no match.", "poor",
               "\"Məlumat yoxdur\" \"təmizdir\" demək deyil: yeni zərərli fayllar hələ heç bir bazada olmaya bilər.",
               "Yeni zərərli proqram diqqətdən kənarda qalır."),
        ),
        "Faylın başladığı prosesdən sonrakı hadisələr; hash-in başqa cihazlarda görünüb-görünmədiyi.",
        "Fayl hələ də cihazdadırmı və yenidən işləyəcəkmi (avtomatik başlama)?",
        "Tapıntıları yazın; Threat Intel nəticəsini sübut kimi saxlayın (uyğunluq olmasa belə).",
        "Threat Intel-də uyğunluğun olmaması nə deməkdir, nə demək deyil?",
    ),
    _before_deciding("file", "Record the file's hash result, how it arrived and what it did after starting, with evidence for each.",
                     "Faylın kimliyi (hash), gəlmə yolu və davranışı birlikdə qiymətləndirilməlidir."),
)

GENERIC = (
    Decision(
        "gen-1", "first_step", "You opened a new alert. What do you do first?",
        (
            _o("a", "Read the alert's events and identify the who, what, where and when.", "best",
               "Hər araşdırma faktlarla başlayır: hansı istifadəçi, hansı cihaz, nə baş verib və nə vaxt.",
               "Sonrakı addımlar dəqiq faktlara söykənir."),
            _o("b", "Decide the verdict from the alert title.", "poor",
               "Başlıq qaydanın nəyi axtardığını deyir, nə baş verdiyini yox.",
               "Tək göstəriciyə əsaslanan qərar tez-tez səhv olur."),
            _o("c", "Look up every IP in the alert in threat intelligence.", "acceptable",
               "Faydalıdır, amma əvvəl hadisələrin özünü anlamaq lazımdır.",
               "Kontekst var, mənzərə hələ yoxdur."),
            _o("d", "Escalate immediately.", "poor",
               "Heç bir fakt toplamadan ötürmək Tier 2-nin işini artırır.",
               "Vaxt itir, prioritet düzgün qiymətləndirilmir."),
        ),
        "Alertin hadisələri: istifadəçi, cihaz, mənbə/təyinat, vaxt.",
        "Bu fəaliyyət bu istifadəçi və cihaz üçün adidirmi?",
        "Identity və Asset kontekstini yoxlayın, sonra zaman xəttinə baxın.",
        "Kim, nə, harada, nə vaxt: bu dörd sualla başlayın.",
    ),
    _before_deciding("gen", "Summarise the facts you confirmed and link the supporting evidence to each finding.",
                     "Yoxlanmış faktlar qərarın əsasıdır."),
)

ACCOUNT = (
    Decision(
        "acct-1", "first_step", "A new account was created by someone who does not normally manage accounts. What do you check first?",
        (
            _o("a", "Who created it, how that person signed in just before (source address, VPN, workstation) and whether that is normal for them.", "best",
               "Hesab yaratmaq özü adi işdir; vacib olan kim tərəfindən və hansı yolla edildiyidir. Yaradanın tanış olmayan yerdən daxil olması "
               "hesabının başqası tərəfindən istifadə olunduğunu göstərə bilər.",
               "Ən vacib suala (yaradan həqiqətən o şəxsdirmi?) erkən cavab axtarırsınız."),
            _o("b", "Disable the new account straight away.", "poor",
               "Bu cavab tədbiridir və Junior analitikin qərarı deyil. Hesab icazəli onboarding üçün yaradılmış ola bilər; həm də yaradanın hesabı "
               "problemlidirsə, yeni hesabı bağlamaq kifayət etmir.",
               "Yeni işçi işsiz qala bilər, ya da əsl problem (yaradanın hesabı) diqqətdən kənarda qalır."),
            _o("c", "Check whether the new account's name looks like a normal naming convention.", "acceptable",
               "Ad bir az kontekst verir (məsələn, \"svc-\" xidmət hesabına bənzəyir), amma adı istənilən kimi seçmək olar. Tək başına sübut deyil.",
               "Bir əlamət görürsünüz, amma əsas sual açıq qalır."),
            _o("d", "Look for an approved service-desk or onboarding request for the account.", "acceptable",
               "Çox faydalıdır: təsdiqlənmiş sorğu varsa, bu icazəli iş ola bilər. Amma sorğu olsa belə, yaradanın necə daxil olduğu da yoxlanmalıdır.",
               "İcazə məsələsini aydınlaşdırırsınız; yaradanın kimliyi hələ təsdiqlənməyib."),
        ),
        "4720 hadisəsi (SubjectUserName = yaradan, TargetUserName = yeni hesab), yaradanın ondan əvvəlki giriş hadisəsi və VPN qeydi.",
        "Yaradanın buna səlahiyyəti varmı (Identity)? Yeni hesab sonra nə edib?",
        "Yaradanın rolunu Identity kontekstində yoxlayın, sonra yeni hesabın girişlərini axtarın.",
        "Hesab yaratmaq adi haldır. Sual budur: bunu kim etdi və bu, həqiqətən o idimi?",
    ),
    Decision(
        "acct-2", "scope", "How do you find out what the new account was meant for?",
        (
            _o("a", "Search for logons and group changes by the new account after it was created.", "best",
               "Yeni hesabın dərhal serverlərə daxil olması və ya qruplara əlavə edilməsi onun nə üçün yaradıldığını göstərir. Yeni işçinin hesabı "
               "adətən ilk gün belə istifadə olunmur.",
               "Hesabın məqsədini davranışından görürsünüz və sübut toplayırsınız."),
            _o("b", "Assume it is an onboarding because accounts are created every week.", "poor",
               "Tez-tez olması bu konkret hadisənin icazəli olduğunu göstərmir. Yoxlamadan qəbul etmək persistence-i gözdən qaçırır.",
               "Gizli giriş yolu açıq qalır və hücumçu ondan istifadə etməyə davam edir."),
            _o("c", "Check the creator's other recent account-management actions (password resets, enables, group changes).", "acceptable",
               "Faydalıdır: yaradanın başqa nə etdiyini göstərir (məs. parol verdi və aktivləşdirdi). Amma yeni hesabın istifadəsi daha birbaşa cavabdır.",
               "Ardıcıllığın bir hissəsini görürsünüz."),
            _o("d", "Ask the creator by email whether they made the account.", "acceptable",
               "Faydalı ola bilər, amma yaradanın hesabı ələ keçirilibsə, e-poçta cavab verən o olmaya da bilər. Loglarla təsdiqləyin.",
               "Məlumat gec gəlir və təsdiq tələb edir."),
        ),
        "Yeni hesabın 4624 giriş hadisələri, qrup dəyişiklikləri (4728/4732) və yaradanın 4722/4724 hadisələri.",
        "Başqa hesablar da yaradılıbmı? Yaradanın sessiyası hələ aktivdirmi?",
        "Tapıntıları yazın: kim yaratdı, haradan, icazə varmı, hesab sonra nə etdi.",
        "Yeni hesabın ilk saatda etdikləri onun niyə yaradıldığını deyir.",
    ),
    _before_deciding("acct", "Record the creator, their sign-in source, whether a request exists and what the new account did, each with evidence.",
                     "Yaradanın kimliyi, səlahiyyəti və yeni hesabın istifadəsi birlikdə qiymətləndirilməlidir."),
)

MULTI = (
    Decision(
        "multi-1", "first_step", "The same workstation has raised several alerts within an hour. How do you start?",
        (
            _o("a", "Put all alerts for the host on one timeline and compare their user, process, destination and times.", "best",
               "Bir hostda qısa vaxtda bir neçə alert ola bilər ki, bir hadisənin müxtəlif mərhələləri olsun. Ortaq varlıqlar (eyni proses, eyni "
               "təyinat) onları birləşdirir; ortaq olmayanlar isə ayırır.",
               "Mənzərəni bütöv görürsünüz və heç bir mərhələni ayrıca bağlamırsınız."),
            _o("b", "Work each alert separately and close them one by one.", "poor",
               "Ayrı-ayrılıqda hər alert zəif görünə bilər; birlikdə isə aydın hekayə danışa bilərlər. Ayrı baxmaq əlaqəni itirir.",
               "Bir hücum üç kiçik hadisə kimi bağlanır və heç biri eskalasiya olunmur."),
            _o("c", "Start with the alert with the highest severity only.", "acceptable",
               "Prioritet vermək doğrudur, amma digər alertləri kənara qoymaq olmaz: ən vacib əlaqə onlarda ola bilər.",
               "Ən ciddi alerti anlayırsınız, amma əlaqəni hələ qurmamısınız."),
            _o("d", "Assume they are one incident because they are on the same host.", "poor",
               "Eyni host təsadüf də ola bilər. Əlaqəni ortaq faktlarla göstərmək lazımdır, fərz etmək yox.",
               "Əlaqəsiz hadisələr bir-birinə qarışır və nəticə zəif əsaslanır."),
        ),
        "Hostun bütün alertləri, onların hadisələri və ortaq varlıqlar (istifadəçi, proses, təyinat IP, vaxt).",
        "Hansı hadisə birinci olub? Hansı proses şəbəkə fəaliyyətinə səbəb olub?",
        "Korrelyasiya panelində əlaqəli hadisələri tapın və hər birini \"Meaningful\" və ya \"Not meaningful\" kimi qiymətləndirin.",
        "Bir neçə alert = bir neçə hadisə? Ortaq olan nədir?",
    ),
    Decision(
        "multi-2", "scope", "How do you decide whether the network alerts belong to the same activity as the program?",
        (
            _o("a", "Check whether the connections start right after the program runs, from the same host, to the same destination throughout.", "best",
               "Zaman ardıcıllığı (proses → dərhal bağlantılar) və eyni təyinat güclü əlaqə əlamətidir. Bu, ehtimalı sübuta çevirir.",
               "Alertləri faktlarla bir-birinə bağlayırsınız."),
            _o("b", "Look up the program's hash; if threat intelligence has no match, treat the program as clean.", "poor",
               "Uyğunluğun olmaması \"təmiz\" demək deyil: yeni fayllar heç bir bazada olmaya bilər. Davranışa baxmaq lazımdır.",
               "Yeni zərərli proqram diqqətdən kənarda qalır."),
            _o("c", "Check whether the program started child processes such as cmd.exe.", "acceptable",
               "Çox faydalıdır: alt proseslər proqramın nə etdiyini göstərir. Amma şəbəkə alertləri ilə əlaqə hələ qurulmalıdır.",
               "Prosesin davranışını görürsünüz; şəbəkə ilə əlaqə hələ açıqdır."),
            _o("d", "Compare the upload volume with the host's normal daily traffic.", "acceptable",
               "Həcmin qeyri-adi olduğunu göstərir, amma onun proqramla əlaqəsini sübut etmir.",
               "Bir alerti dərinləşdirirsiniz, əlaqə isə hələ sübut olunmayıb."),
        ),
        "Proses yaradılması (proqram və alt prosesləri), eyni təyinata gedən bağlantılar və onların vaxtları.",
        "Hansı məlumat göndərilib? Başqa hostlar da eyni ünvana qoşulubmu?",
        "Bütün mərhələləri bir zaman xəttində yazın və nəticənin \"Timeline findings\" bölməsində vaxtlarla göstərin.",
        "Əlaqə \"eyni host\" ilə yox, \"eyni proses zənciri və eyni təyinat\" ilə sübut olunur.",
    ),
    _before_deciding("multi", "Write one timeline that links every alert with shared evidence, and state whether they form one incident.",
                     "Hər alertin hansı ortaq faktla bir-birinə bağlandığı qərarın əsasıdır."),
)

FAMILY_BY_RULE = {
    "CDS-DR-001": AUTH, "CDS-DR-002": AUTH, "CDS-DR-010": AUTH,
    "CDS-DR-003": POWERSHELL,
    "CDS-DR-004": PRIVILEGED, "CDS-DR-009": PRIVILEGED,
    "CDS-DR-005": OUTBOUND,
    "CDS-DR-006": LOCKOUTS,
    "CDS-DR-007": WEB,
    "CDS-DR-008": DATA,
    "CDS-DR-011": FILE,
    "CDS-DR-012": ACCOUNT,
}
# Scenarios whose lesson is not the rule's usual question get their own decision points.
FAMILY_BY_SCENARIO = {"SCN-12": MULTI}
ALL: tuple[tuple[Decision, ...], ...] = (AUTH, POWERSHELL, PRIVILEGED, OUTBOUND, DATA, LOCKOUTS, WEB, FILE, ACCOUNT, MULTI, GENERIC)


def for_rule(rule_id: str | None, scenario_key: str | None = None) -> tuple[Decision, ...]:
    return FAMILY_BY_SCENARIO.get(scenario_key or "") or FAMILY_BY_RULE.get(rule_id or "", GENERIC)


def find(family: tuple[Decision, ...], decision_id: str) -> Decision | None:
    return next((d for d in family if d.id == decision_id), None)


def feedback(d: Decision, o: Option) -> dict:
    return {"assessment": ASSESSMENT[o.quality], "why": o.why_az, "consequence": o.consequence_az,
            "evidence": d.evidence_az, "missing": d.missing_az, "next_step": d.next_az}


def serialize(decisions: tuple[Decision, ...], state: dict) -> list[dict]:
    """Public view. Quality and feedback appear only for decisions the analyst has already answered."""
    out = []
    for d in decisions:
        st = state.get(d.id) or {}
        item = {"id": d.id, "stage": d.stage, "stage_label": STAGES[d.stage], "prompt": d.prompt,
                "options": [{"id": o.id, "text": o.text} for o in d.options],
                "hint": d.hint_az if st.get("hint_used") else None, "hint_used": bool(st.get("hint_used")),
                "answer": None}
        if st.get("choice"):
            o = next(o for o in d.options if o.id == st["choice"])
            item["answer"] = {"choice": o.id, "points": st["points"], "max": QUALITY_POINTS["best"], "at": st["at"],
                              "feedback": feedback(d, o)}
        out.append(item)
    return out


def score(decisions: tuple[Decision, ...], state: dict) -> dict:
    """Decision-making score: answered points over the maximum for all decision points (unanswered count as 0)."""
    mx = QUALITY_POINTS["best"] * len(decisions)
    got = sum((state.get(d.id) or {}).get("points", 0) for d in decisions)
    answered = sum(1 for d in decisions if (state.get(d.id) or {}).get("choice"))
    hints = sum(1 for d in decisions if (state.get(d.id) or {}).get("hint_used"))
    best = sum(1 for d in decisions if (state.get(d.id) or {}).get("quality") == "best")
    poor = sum(1 for d in decisions if (state.get(d.id) or {}).get("quality") == "poor")
    return {"points": got, "max": mx, "percent": round(100 * got / mx) if mx else 0, "answered": answered,
            "total": len(decisions), "best": best, "poor": poor, "hints": hints}
