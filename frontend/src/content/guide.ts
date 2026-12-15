/**
 * Beginner guide ("Bələdçi"): Azerbaijani explanations from the mentor for every console page and for
 * each panel of the investigation workspace. It explains what a screen is for, what to do next and
 * what the jargon means. It never contains scenario answers or verdict hints: only how to think.
 */

export interface Term {
  term: string
  az: string
}

export interface PageGuide {
  /** Short Azerbaijani title for the page. */
  title: string
  /** One or two sentences: what this screen is and why a SOC analyst uses it. */
  what: string
  /** Concrete next steps, in order. */
  steps: string[]
  /** Jargon on this screen, explained simply. */
  terms: Term[]
}

const T = {
  log: { term: 'Log', az: 'Kompüter və serverlərin "gündəliyi": kim, nə vaxt, harada, nə etdi. Hər sətir bir hadisədir (event).' },
  event: { term: 'Event', az: 'Bir hadisə qeydi: məsələn, bir giriş cəhdi və ya bir proqramın açılması.' },
  alert: { term: 'Alert', az: 'Detection qaydası şübhəli bir şey tapanda yaranan siqnal. Hər alert hücum demək deyil: onu araşdırmaq lazımdır.' },
  severity: { term: 'Severity', az: 'Ciddilik dərəcəsi: low (aşağı), medium (orta), high (yüksək), critical (kritik).' },
  sla: { term: 'SLA', az: 'Alertə cavab vermək üçün verilən vaxt limiti. Vaxt keçərsə alert "gecikmiş" sayılır.' },
  triage: { term: 'Triage', az: 'İlkin çeşidləmə: alertə qısa baxıb onun nə qədər təcili olduğuna qərar vermək.' },
  investigation: { term: 'Investigation', az: 'Araşdırma: alertin arxasında nə baş verdiyini sübutlarla müəyyən etmək.' },
  evidence: { term: 'Evidence', az: 'Sübut: qərarınızı əsaslandıran konkret log, IP yoxlaması və ya müşahidə.' },
  tp: { term: 'True Positive', az: 'Alert doğrudur: həqiqətən zərərli fəaliyyət baş verib.' },
  fp: { term: 'False Positive', az: 'Yalan həyəcan: qayda səhv işləyib, təhlükə yoxdur.' },
  inc: { term: 'Inconclusive', az: 'Sübutlar qərar vermək üçün kifayət etmir. Belə hallarda iş adətən Tier 2-yə ötürülür.' },
  bp: { term: 'Benign Positive', az: 'Qayda düzgün işləyib, fəaliyyət real olub, amma icazəli və zərərsizdir (məsələn, planlı admin işi).' },
  escalation: { term: 'Eskalasiya', az: 'Məsələni yuxarı səviyyəyə (senior analitik / incident response) ötürmək. Yalnız real və ciddi təhlükədə lazımdır.' },
  incident: { term: 'Incident', az: 'Təsdiqlənmiş təhlükəsizlik hadisəsi. Ona komanda olaraq cavab verilir: məhdudlaşdırma, aradan qaldırma, bərpa.' },
  ioc: { term: 'IOC', az: 'Indicator of Compromise: zərərli olduğu bilinən IP, domen və ya fayl hash-i.' },
  mitre: { term: 'MITRE ATT&CK', az: 'Hücumçuların istifadə etdiyi texnikaların beynəlxalq kataloqu. Hər texnikanın kodu var, məsələn T1110 (parol təxmini).' },
  playbook: { term: 'Playbook', az: 'Müəyyən növ alert üçün addım-addım yoxlama təlimatı.' },
  rule: { term: 'Detection rule', az: 'Logları avtomatik yoxlayan qayda: "10 dəqiqədə 5 uğursuz giriş olarsa, alert yarat" kimi.' },
  ip: { term: 'IP ünvanı', az: 'Kompüterin şəbəkədəki ünvanı. 10.x, 172.16–31.x, 192.168.x daxili, qalanları isə xarici (internet) ünvanlardır.' },
  hash: { term: 'Hash (SHA256)', az: 'Faylın unikal "barmaq izi". Eyni fayl həmişə eyni hash verir, ona görə zərərli faylları hash ilə tanımaq olur.' },
  case: { term: 'Case', az: 'Əlaqəli alertləri, incident-ləri və sübutları bir yerdə toplayan iş qovluğu.' },
  handover: { term: 'Handover', az: 'Növbə bitəndə açıq işləri növbəti analitikə ötürmə qeydi.' },
  xp: { term: 'XP', az: 'Təcrübə xalı. Düzgün və keyfiyyətli işə görə verilir, sadəcə düymə basmağa görə verilmir.' },
} satisfies Record<string, Term>

interface Entry extends PageGuide {
  match: (path: string) => boolean
}

const is = (p: string) => (path: string) => path === p
const starts = (p: string) => (path: string) => path.startsWith(p)
const detail = (p: string) => (path: string) => path.startsWith(p) && path.length > p.length

// Order matters: the first match wins, so more specific paths come first.
const ENTRIES: Entry[] = [
  {
    match: is('/'),
    title: 'Ümumi baxış (Overview)',
    what: 'SOC-un "idarə paneli". Burada son dövrdə neçə log gəldiyini, neçə alert yarandığını və hansıların açıq qaldığını görürsünüz. Rəqəmlərin hamısı real məlumatdan hesablanır.',
    steps: [
      'Yeni başlayırsınızsa, sol menyudan "Learning Center" → "Scenarios" bölməsinə keçin və SCN-01 ilə başlayın.',
      'Log yoxdursa, rəqəmlər sıfır olacaq. "Log Explorer" → "Ingestion" bölməsindən nümunə log yükləyə bilərsiniz.',
      'Açıq alertləri görmək üçün "Alert Queue" səhifəsinə keçin.',
    ],
    terms: [T.log, T.alert, T.severity, T.incident],
  },
  {
    match: starts('/logs'),
    title: 'Log Explorer',
    what: 'Bütün logların toplandığı yer. Analitik burada "nə baş verib?" sualına cavab axtarır: istifadəçi, IP, kompüter və ya Event ID üzrə axtarış edir.',
    steps: [
      '"Events" tabında yuxarıdakı axtarış qutusuna istifadəçi adı, IP və ya söz yazın.',
      'Vaxt aralığını seçin (məsələn "Last 24 hours") ki, nəticələr azalsın.',
      'Bir sətrə klikləyəndə logun tam məzmunu (raw) açılır: orada bütün detallar var.',
      '"Ingestion" tabında nümunə log faylları yükləyə və ya süni log yarada bilərsiniz.',
      '"Windows Event IDs" tabında Windows hadisə kodlarının mənası izah olunur (məsələn, 4625 = uğursuz giriş).',
    ],
    terms: [T.log, T.event, T.ip],
  },
  {
    match: detail('/alerts/'),
    title: 'Alert detalları',
    what: 'Bir alertin bütün məlumatı: hansı qayda onu yaradıb, hansı loglar səbəb olub, hansı istifadəçi və kompüter iştirak edir.',
    steps: [
      'Əvvəlcə alertin başlığını və təsvirini oxuyun: qayda nəyi tutub?',
      'Aşağıdakı loglara baxın: neçə hadisə var, hansı vaxtda baş verib?',
      'Araşdırmaya başlamaq üçün "Start investigation" düyməsini basın.',
      'Alert açıq aydın yalan həyəcandırsa, səbəbini yazıb bağlaya bilərsiniz. Amma əmin deyilsinizsə, araşdırın.',
    ],
    terms: [T.alert, T.severity, T.sla, T.triage],
  },
  {
    match: starts('/alerts'),
    title: 'Alert növbəsi (Alert Queue)',
    what: 'SOC-un "gələn məktublar qutusu". Detection qaydalarının yaratdığı bütün alertlər buraya düşür. Sizin işiniz onları götürüb araşdırmaqdır.',
    steps: [
      'Ən yuxarıdakı, yəni ən təcili alertə baxın. Sıralama ciddiliyə və vaxta görədir.',
      'Rəngli nişan ciddiliyi, saat isə SLA vaxtının nə qədər qaldığını göstərir.',
      'Alertə klikləyin, sonra "Assign to me" ilə onu özünüzə götürün.',
      'Alert səhifəsində "Start investigation" basaraq araşdırmaya keçin.',
    ],
    terms: [T.alert, T.severity, T.sla, T.triage],
  },
  {
    match: detail('/investigations/'),
    title: 'Araşdırma iş sahəsi',
    what: 'Əsas iş burada görülür. Səhifə nömrələnmiş bölmələrdən ibarətdir (01-dən 11-ə). Yuxarıdan aşağı gedin. Hər bölmənin altında qısa izah var.',
    steps: [
      '01–06: alertin özünə, loglara, vaxt xəttinə, IP-lərə, istifadəçi və kompüterə baxın. "Nə baş verib?" sualını cavablandırın.',
      '07: eyni istifadəçi və ya IP ilə başqa hadisələr varmı, yoxlayın.',
      '09: qərarınız üçün vacib olan hər faktı "Collect evidence" ilə sübut kimi əlavə edin.',
      '10: playbook yoxlama siyahısındakı addımları işarələyin.',
      '11: qərar verin, əsaslandırma yazın və "Submit investigation" basın. Göndərəndən sonra mentor qiymətləndirəcək.',
    ],
    terms: [T.investigation, T.evidence, T.tp, T.fp, T.bp, T.inc, T.escalation],
  },
  {
    match: starts('/investigations'),
    title: 'Araşdırmalarım (Investigations)',
    what: 'Başladığınız bütün araşdırmaların siyahısı: açıq olanlar və göndərilib qiymətləndirilənlər.',
    steps: [
      'Açıq araşdırmanı davam etdirmək üçün ona klikləyin.',
      'Qiymətləndirilmiş araşdırmada mentorun rəyini və balınızı görəcəksiniz.',
      'Yeni araşdırma "Alert Queue"-dan və ya "Learning Center" → "Scenarios"-dan başlayır.',
    ],
    terms: [T.investigation, T.evidence],
  },
  {
    match: starts('/incidents'),
    title: 'Incident-lər',
    what: 'Təsdiqlənmiş və eskalasiya edilmiş təhlükəsizlik hadisələri. Bunlara artıq senior komanda cavab verir.',
    steps: [
      'Junior analitik kimi incident-ə qeyd (note) əlavə edə bilərsiniz: məsələn, yeni tapdığınız fakt.',
      'Statusu dəyişmək və məhdudlaşdırma (containment) tədbirlərini qeyd etmək senior analitikin işidir.',
      'Incident-in vaxt xəttindən cavab tədbirlərinin necə getdiyini izləyin.',
    ],
    terms: [T.incident, T.escalation],
  },
  {
    match: starts('/cases'),
    title: 'Case-lər (iş qovluqları)',
    what: 'Bir-biri ilə əlaqəli alertləri, incident-ləri və sübutları bir qovluqda toplamaq üçündür. Hesabat (report) case əsasında yazılır.',
    steps: [
      'Yeni case yaradın, başlıq və qısa təsvir yazın.',
      'Əlaqəli alert, incident və sübutları case-ə bağlayın.',
      'İş bitəndə yekun qiymətləndirməni yazıb case-i bağlayın.',
    ],
    terms: [T.case, T.incident, T.evidence],
  },
  {
    match: starts('/reports'),
    title: 'Hesabatlar (SOC Reports)',
    what: 'Rəsmi təhlükəsizlik hesabatı: nə baş verdi, necə aşkar edildi, nə edildi və nə tövsiyə olunur. PDF kimi yüklənir.',
    steps: [
      'Case və ya incident üzrə yeni hesabat yaradın.',
      'Hər bölməni öz sözlərinizlə doldurun. Faktlar (alertlər, vaxt xətti) avtomatik əlavə olunur.',
      'Keyfiyyət balına baxın: hansı bölmələr zəifdir?',
      'Hazır olanda "Finalize" edin. Bundan sonra hesabat dəyişdirilmir.',
    ],
    terms: [T.incident, T.case],
  },
  {
    match: starts('/shifts'),
    title: 'Növbələr (Shift Management)',
    what: 'SOC 24 saat işləyir. Hər analitik növbəsini başladır və bitirəndə açıq işləri növbəti adama ötürür.',
    steps: [
      'İşə başlayanda növbənizi başladın.',
      'Növbə bitəndə handover qeydi yazın: hansı alertlər açıqdır, nəyə diqqət etmək lazımdır.',
      'Sizə ötürülmüş handover varsa, onu oxuyub "Acknowledge handover" ilə təsdiqləyin.',
    ],
    terms: [T.handover],
  },
  {
    match: is('/detection-rules/lab'),
    title: 'Detection Testing Lab',
    what: 'Qaydaları hazır test məlumatı üzərində sınamaq üçün laboratoriya. Qaydanın neçə hücumu tutduğunu və neçə yalan həyəcan verdiyini göstərir.',
    steps: [
      'Qayda və test məlumatı (dataset) seçin, "Run test" basın.',
      'Nəticəyə baxın: TP (düzgün tutulan), FP (yalan həyəcan), FN (qaçırılan).',
      'Həddi (threshold) dəyişib yenidən sınayın: həssaslıq artanda yalan həyəcan da arta bilər.',
    ],
    terms: [T.rule, T.tp, T.fp],
  },
  {
    match: starts('/detection-rules'),
    title: 'Detection qaydaları',
    what: 'Logları avtomatik yoxlayan qaydalar. Hər alert bu qaydalardan birinin işləməsi nəticəsində yaranır.',
    steps: [
      'Bir qaydaya klikləyin və onun nəyi axtardığını oxuyun ("logic" hissəsi).',
      'Qaydanın MITRE texnikasına baxın: hansı hücum növünü tutur?',
      'Qaydanı sınamaq üçün "Testing Lab" bölməsinə keçin, və ya qayda səhifəsində "Run rule now" basın.',
    ],
    terms: [T.rule, T.mitre, T.alert],
  },
  {
    match: starts('/mitre'),
    title: 'MITRE ATT&CK',
    what: 'Hücum texnikalarının kataloqu. Hər texnikanın yanında onu tutan qaydalarımız və ona aid təlim ssenariləri göstərilir.',
    steps: [
      'Bir texnikaya klikləyin və onun nə demək olduğunu oxuyun.',
      'Hansı qaydanın bu texnikanı aşkar etdiyinə baxın.',
      'Texnikaya aid ssenari varsa, oradan məşq edə bilərsiniz.',
    ],
    terms: [T.mitre, T.rule],
  },
  {
    match: starts('/threat-intel'),
    title: 'Threat Intelligence',
    what: 'Zərərli olduğu bilinən IP, domen və fayl hash-lərinin bazası. Araşdırmada tapdığınız ünvanı buradan yoxlayırsınız.',
    steps: [
      'Axtarışa IP, domen və ya hash yazın.',
      'Nəticə "malicious" (zərərli), "suspicious" (şübhəli) və ya heç nə ola bilər. Tapılmaması avtomatik olaraq "təmiz" demək deyil.',
      'Araşdırma zamanı bu yoxlamanı birbaşa iş sahəsindən də edə bilərsiniz.',
    ],
    terms: [T.ioc, T.ip, T.hash],
  },
  {
    match: starts('/playbooks'),
    title: 'Playbook-lar',
    what: 'Hər alert növü üçün addım-addım yoxlama təlimatları. Nə yoxlamalı olduğunuzu bilmədikdə buraya baxın.',
    steps: [
      'Araşdırdığınız alert növünə uyğun playbook-u açın.',
      'Addımları ardıcıl oxuyun: hər addım bir sualdır ("hesab admindirmi?", "IP xaricidirmi?").',
      'Araşdırma iş sahəsində eyni siyahı 10-cu bölmədə var.',
    ],
    terms: [T.playbook, T.escalation],
  },
  {
    match: detail('/learning/scenarios/'),
    title: 'Təlim ssenarisi',
    what: 'Hazır təlim tapşırığı. "Start scenario" basanda sistem süni loglar və bir alert yaradır. Siz onu real alert kimi araşdırırsınız, sonra mentor qiymətləndirir.',
    steps: [
      'Tapşırığın təsvirini və məqsədini oxuyun.',
      '"Start scenario" basın, sonra "Continue investigation" ilə iş sahəsinə keçin.',
      'Araşdırıb qərar verin və göndərin.',
      'Göndərəndən sonra (əvvəl yox!) bu səhifədə düzgün cavabı və mentorun izahını görəcəksiniz.',
    ],
    terms: [T.alert, T.investigation, T.xp],
  },
  {
    match: detail('/learning/topics/'),
    title: 'Öyrənmə mövzusu',
    what: 'Bir mövzunun Azərbaycan dilində izahı. Hər bölmənin altında "Sadə dillə" izah və gündəlik həyatdan nümunə var. Sonda variantlı test və yazılı suallar gəlir.',
    steps: [
      'Hər bölmədə əvvəlcə əsas mətni, sonra "Sadə dillə" və "Gündəlik həyatdan nümunə" qutularını oxuyun.',
      'Variantlı testdə 5 sualdan 3-ü düzgün olsa, keçmiş sayılırsınız.',
      'Yazılı suallarda cavabı öz sözlərinizlə yazın, sonra nümunə cavabla müqayisə edib hansı fikirləri tapdığınızı işarələyin.',
      'İlk dəfə keçəndə XP qazanırsınız. Sonra testi istədiyiniz qədər təkrarlaya bilərsiniz.',
    ],
    terms: [T.xp],
  },
  {
    match: (path) => /^\/learning\/tracks\/[^/]+\/certificate$/.test(path),
    title: 'Trek sertifikatı',
    what: 'Trekin sertifikat tələbləri və sertifikatınız. Sertifikat bütün modullar, məcburi real alət tapşırıqları və yekun insident hesabatı tamamlananda verilir. Hər sertifikatın unikal ID-si və yoxlama linki var.',
    steps: [
      'Tələblər siyahısında hansı hissənin qaldığını görün.',
      'Sertifikat verildikdən sonra yoxlama linkini işəgötürənə göndərə bilərsiniz: link yalnız ad, trek və tarixi göstərir.',
    ],
    terms: [T.xp],
  },
  {
    match: (path) => /^\/learning\/tracks\/[^/]+\/[^/]+$/.test(path),
    title: 'Trek modulu',
    what: 'Hər modulun hissələri: "Theory" (nəzəriyyə), "Knowledge check" (hər alt başlığın sualları), "Practical lab" (simulyatorda 6–10 tapşırıq), "SOC scenario" (insident araşdırması və mentor həlli), "Real tools" (öz kompüterinizdə real alət tapşırıqları, XP vermir) və "Completion". Yekun modulda əlavə olaraq 10 bölməli "Incident report" var.',
    steps: [
      'Nəzəriyyəni oxuyun və hər alt başlığın bilik yoxlamasını keçin: lab yalnız bundan sonra açılır.',
      'Labda tapşırıqların səviyyəsi var: Beginner tapşırıqda ipucu açıqdır, Intermediate-də "Show hint" ilə açılır, Advanced-də ipucu yoxdur.',
      'Lab keçiləndə SOC ssenarisi açılır. Düzgün cavablar və mentor həlli yalnız göndərəndən sonra göstərilir.',
      'Yekun hesabat rubrika ilə 100 bal üzərindən qiymətləndirilir, keçid balı 70-dir. Nümunə hesabat keçəndə və ya 3 cəhddən sonra açılır.',
      '"Real tools" tapşırıqlarında yoxlama siyahısını tamamlayıb "I completed this task" basın: bu sertifikat üçün lazımdır, amma XP vermir.',
    ],
    terms: [T.xp],
  },
  {
    match: starts('/learning/tracks/'),
    title: 'Öyrənmə treki',
    what: 'Trekin yol xəritəsi: bölmələr və modullar. Bütün treklər eyni sintetik şirkətin (CDS Lab Corp) hadisələri üzərində qurulub, real sistemlərə heç bir sorğu getmir. "hazırlanır" yazılan modullar hələ yazılır.',
    steps: [
      'Modulları ardıcıllıqla keçin: 1-ci moduldan başlayın.',
      'Hər modul kartında dərs, lab, SOC, real alət tapşırıqları və hesabat vəziyyəti görünür.',
      'Bütün tələblər tamamlananda "Certificate" düyməsi ilə sertifikatınızı alın.',
    ],
    terms: [T.xp],
  },
  {
    match: starts('/learning/networking/tools'),
    title: 'Şəbəkə lab alətləri',
    what: 'Brauzerdə işləyən lab terminalı, SW1 switch-inin Cisco CLI simulyatoru və subnet kalkulyatoru (sintetik şəbəkə, real sistemə sorğu getmir), həmçinin Cisco Packet Tracer, Wireshark və Nmap üçün öz kompüterinizdə addım-addım təlimat.',
    steps: [
      'Terminalda "help" yazın, sonra ipconfig /all, ping, tracert, nslookup, netstat -ano əmrlərini sınayın.',
      'Cisco CLI-də "?" yazın, sonra show interfaces status, show mac address-table və conf t → interface → no shutdown sınayın.',
      'Subnet kalkulyatoruna IP/prefix yazıb şəbəkə, broadcast və host sayını görün.',
      'Real alətləri yalnız öz şəbəkənizdə işlədin.',
    ],
    terms: [T.ip],
  },
  {
    match: detail('/learning/networking/'),
    title: 'Networking modulu',
    what: 'Hər modulun beş hissəsi var: "Theory" — alt başlıqlar, cədvəllər və Cisco Packet Tracer tapşırıqları; "Knowledge check" — hər alt başlığın öz sualları; "Practical lab" — terminal, Cisco CLI, Wireshark üslubunda capture və subnet kalkulyatoru ilə tapşırıqlar; "SOC scenario" — sübutlara baxıb insidenti araşdırmaq; "Completion" — nəticə və XP.',
    steps: [
      'Soldakı siyahıdan alt başlıqları bir-bir oxuyun; Packet Tracer tapşırığını edəndən sonra özünüz "done" qeyd edin (XP vermir).',
      'Hər alt başlığın bilik yoxlamasını keçin. Hamısı keçiləndə lab açılır.',
      'Labda cavabı alətlərdə tapıb yazın. Lab keçiləndə SOC ssenarisi açılır: sualları cavablayın və öz nəticənizi yazın.',
      'Düzgün cavablar və mentorun nümunə cavabı yalnız göndərəndən sonra göstərilir. XP hər yoxlama, lab və SOC üçün bir dəfə verilir.',
    ],
    terms: [T.ip],
  },
  {
    match: starts('/learning/networking'),
    title: 'Networking',
    what: 'Şəbəkə yol xəritəsi: 5 bölmədə 23 modul — əsaslar, IP və routing, şəbəkə xidmətləri, şirkət şəbəkəsi, təhlükəsizlik və SOC. Bütün 23 modul tam versiyadadır: hər modulda çoxlu alt başlıq, hər dərsdən sonra suallar, Packet Tracer tapşırıqları, laboratoriya (terminal, Wireshark capture, Cisco CLI, subnet kalkulyatoru, sübut analizi), SOC ssenarisi və FAQ var.',
    steps: ['1-ci moduldan başlayın.', 'Hər modulda: nəzəriyyə → bilik yoxlaması → lab → SOC ssenarisi → tamamlanma.', '"Network lab tools" düyməsi ilə alətləri ayrıca açın.'],
    terms: [T.ip],
  },
  {
    match: starts('/learning'),
    title: 'Learning Center',
    what: 'Öyrənmə mərkəzi. "Topics" tabında nəzəri mövzular, "Scenarios" tabında praktiki tapşırıqlar, "Glossary" tabında isə bütün terminlərin izahı var. Hər mövzunun sonunda onu tətbiq edə biləcəyiniz ssenarilər göstərilir.',
    steps: [
      'Tam yenisinizsə: "Topics" tabından əvvəlcə "SOC Fundamentals", "SIEM" və "Windows Event Logs" mövzularını oxuyun.',
      'Sonra "Scenarios" tabına keçin və "beginner" (başlanğıc) səviyyəli ssenari ilə başlayın.',
      'Hər ssenaridən sonra mentorun rəyini oxuyun: ən çox oradan öyrənəcəksiniz.',
      'Tabların altındakı "Tracks" sırasında "Networking" bölməsi var: şəbəkə mövzuları nəzəri və praktiki hissələrlə.',
      'Eyni sırada yeni treklər də var: Windows Event Logs, Linux Logs, SIEM, Phishing və Malware Triage. "hazırlanır" yazılan treklər mərhələ-mərhələ açılır.',
    ],
    terms: [T.investigation, T.xp],
  },
  {
    match: starts('/performance'),
    title: 'Mənim nəticələrim (My Performance)',
    what: 'XP-niz, səviyyəniz və dəqiqliyiniz. Səviyyələr "Trainee"-dən başlayır və "Tier 2 Ready"-yə qədər gedir.',
    steps: [
      'XP-nin haradan gəldiyinə baxın: araşdırmalar, hesabatlar, testlər.',
      'Dəqiqlik göstəricisi sürətdən daha vacibdir. Tələsmədən düzgün qərar verin.',
    ],
    terms: [T.xp],
  },
  {
    match: starts('/profile'),
    title: 'Profil',
    what: 'Şəxsi məlumatlarınız, parolunuz, aktiv sessiyalarınız və hesabınızdakı son əməliyyatlar.',
    steps: [
      'Mentor izahlarının dilini ("Mentor explanation language") burada dəyişə bilərsiniz.',
      '"Account activity" cədvəlində hesabınıza kim, nə vaxt və hansı IP-dən daxil olduğunu görürsünüz.',
      'Tanımadığınız sessiya görsəniz, digər sessiyaları bağlayın və parolu dəyişin.',
    ],
    terms: [T.ip],
  },
]

export function guideFor(pathname: string): PageGuide | null {
  const path = pathname.replace(/\/+$/, '') || '/'
  return ENTRIES.find((e) => e.match(path)) ?? null
}

/** One-line hints for the numbered panels of the investigation workspace (by panel id). */
export const PANEL_GUIDES: Record<string, string> = {
  overview: 'Alertin "pasportu": hansı qayda işləyib, nə vaxt, hansı istifadəçi və kompüter. Əvvəlcə bunu oxuyun və "qayda nəyi tutub?" sualına cavab verin.',
  decisions: 'Qərar nöqtələri: real SOC-da hər addımda "indi nəyi yoxlamalıyam?" sualı olur. Hər sualda ən məntiqli addımı seçin və "Confirm decision" basın. İlk seçiminiz qiymətləndirilir və dəyişmir, ona görə tələsməyin. Michael Carter dərhal izah edir: addım uyğun idimi, hansı sübut lazımdır, nə hələ məlum deyil və növbəti addım nədir. Rəy alertin son qərarını (True/False Positive) demir: o yalnız göndərdikdən sonra qiymətləndirilir. İpucu lazımdırsa "Hint" düyməsi var, amma 1 bal aparır.',
  'related-events': 'Alerti yaradan loglar. Hər sətrə baxın: nə baş verib, uğurlu olubmu, nə vaxt? Vacib sətri sübut kimi əlavə edin.',
  timeline: 'Hadisələrin vaxt ardıcıllığı. Sual: əvvəl nə oldu, sonra nə oldu? Rəngli nöqtələr hadisənin növünü göstərir (giriş, proses, şəbəkə, hesab). Filtrlərlə yalnız bir istifadəçiyə və ya hosta baxa bilərsiniz. Sarı xətt uzun fasiləni göstərir. Sətrə klikləsəniz detallar açılır.',
  source: 'Fəaliyyətin haradan gəldiyi. IP daxilidir (10.x, 192.168.x) yoxsa xarici? Xarici IP-ni threat intelligence-də yoxlayın.',
  destination: 'Fəaliyyətin hara yönəldiyi: hansı server və ya xarici ünvan. Qeyri-adi port və ya ünvan diqqət tələb edir.',
  'user-host': 'İstifadəçi və kompüter haqqında məlumat. Hesab admindirmi? Kompüter kimə aiddir, nə qədər vacibdir? Bu, qərarınızı dəyişə bilər.',
  correlation: '"Find related events" alertlə eyni istifadəçi, host, IP, proses və ya indikatoru olan hadisələri tapır. Bal əlaqənin nə qədər güclü olduğunu göstərir, hücum olub-olmadığını yox. "Why?" ilə səbəbinə baxın və hər hadisə üçün özünüz qərar verin: Meaningful (vacibdir) və ya Not meaningful. Vacib saydıqlarınız Timeline-a düşür.',
  mitre: 'Qayda bəzi hücum texnikalarını təklif edir. Siz yalnız sübutlarınızın həqiqətən dəstəklədiyi texnikaları seçin. Hücum yoxdursa, boş saxlamaq da düzgün ola bilər.',
  evidence: 'Qərarınız üçün vacib olan hər faktı burada sübut kimi saxlayın. Əvvəlcə "Findings" bölməsində öyrəndiyiniz faktları qısa cümlələrlə yazın (məs. "j.smith 14 uğursuz cəhddən sonra daxil olub"). Sonra hər sübutu açıb: aktuallığını seçin (Confirmed: başqa mənbə ilə təsdiqlənib; Supporting: dəstəkləyir, tək başına sübut deyil; Unverified: hələ yoxlanmayıb; Irrelevant: yoxlanıb, aidiyyəti yoxdur), vacibdirsə ulduzla işarələyin və hansı tapıntını dəstəklədiyini qeyd edin. Gündəlik nümunə: məhkəmədə hər şahidin sözü ayrıca qiymətləndirilir, sübutlar da elə. Sübutu olmayan tapıntı hələ fərziyyədir. Bütün dəyişikliklər tarixçədə qalır, amma sübutun özü və hash-i dəyişmir.',
  notes: 'Playbook yoxlama siyahısı və qeydləriniz. Hər addımı yoxladıqca işarələyin, düşüncələrinizi qeyd edin.',
  verdict: 'Nəticə 8 hissədən ibarətdir, sanki rəhbərə hesabat yazırsınız: 1) alert nə idi, 2) nəyi öyrənməli idiniz, 3) hansı sübutlara əsaslandınız (EVD-… ID-ləri ilə), 4) zaman ardıcıllığı (vaxtlarla), 5) əlaqəli hadisələr, 6) niyə belə qərara gəldiniz, 7) təsnifat: True Positive (real hücum), False Positive (yalan həyəcan), Benign Positive (real, amma icazəli və zərərsiz) və ya Inconclusive (sübut kifayət deyil), 8) indi nə edilməlidir. "Insert my findings" və "Insert collected events" düymələri öz qeydlərinizi mətnə köçürür. Qaralama avtomatik saxlanır. Göndərdikdən sonra 7 bacarıq üzrə izahlı qiymət alırsınız.',
}
