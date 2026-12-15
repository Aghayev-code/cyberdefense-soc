"""A small test-only track that uses every engine feature of the SOC expansion tracks (never registered in the app)."""
from app.training.networking.mods._h import L, Q, S, T
from app.training.tracks.engine import ExtTask, ReportSpec, Soc, TrackModule, prepare
from app.training.tracks.registry import Track

LESSON = L("events", "Eventlər", "Qısa", [S("Başlıq", "Mətn")], [
    Q("q1", "4625 nədir?", ["Uğursuz giriş", "Uğurlu giriş", "Çıxış"], 0, "4625 — uğursuz giriş cəhdidir."),
    Q("q2", "Bu logda nə görünür?", ["Brute force", "Normal iş"], 0, "Qısa müddətdə çoxlu 4625.",
      context="10:00:01 4625 admin\n10:00:02 4625 admin"),
])
LAB = (
    T("l1", "evidence", "Neçə uğursuz giriş var?", "3 dənə.", accept=("3",), hint="4625-ləri sayın.", level="beginner"),
    T("l2", "evidence", "Hansı hesab?", "admin.", accept=("admin",), hint="Hesab sahəsinə baxın.", level="advanced"),
)
SOC = Soc("Demo SOC", "Brief", (("Log", "4625 x3"),),
          (T("s1", "evidence", "Hökm?", "True positive.", options=("True positive", "False positive"), correct=0),),
          "Nəticəni yazın.", "Model cavab: brute force.", ("4625 seriyası",), level="intermediate",
          solution=(("Yanaşma", "Əvvəl 4625-ləri sayın."), ("Nəticə", "True positive.")))
EXT = (ExtTask("x1", "Event Viewer", "4625-i öz kompüterinizdə tapın", ("Quraşdırma lazım deyil.",),
               (("do", "eventvwr.msc açın"),), "4625 eventləri görünür.", ("Filtr quruldu",)),
       ExtTask("x2", "Sysmon", "Əlavə (məcburi deyil)", (), (("do", "..."),), "...", ("...",), required=False))
SPEC = ReportSpec(
    sources=("Security.evtx", "Sysmon"),
    timeline=(("Uğursuz girişlər", ("4625",)), ("Uğurlu giriş", ("4624",)), ("Yeni servis", ("7045",))),
    iocs=(("Hücumçu IP", ("203.0.113.50",)), ("Zərərli servis", ("updsvc",))),
    mitre=("T1110", "T1543.003"),
    severity=("high", "critical"),
    findings=(("Brute force", ("brute",)), ("Persistence", ("persistence", "servis"))),
    verdict=("true positive",),
    model=(("summary", "Model xülasə."), ("conclusion", "True positive.")),
    ioc_decoys=(("10.0.0.10", "domain controller-dir, hücumçu deyil"),),
    mitre_wrong=("T1566",),
    verdict_wrong=("false positive",),
    min_actions=3,
)
MODULE = prepare(TrackModule(key="demo-capstone", num=1, category="capstone", title="Demo Capstone", title_az="Demo",
                             icon="🏁", summary="Demo", lessons=(LESSON,), lab=LAB, soc=SOC, ext=EXT, report=SPEC))
PLANNED = TrackModule(key="demo-next", num=2, category="capstone", title="Next", title_az="Növbəti", icon="⏳",
                      summary="Hazırlanır", status="planned")
TRACK = Track("demo", "Demo Track", "Demo trek", "🧪", "Test", (("capstone", "Capstone"),), (MODULE,), "demo",
              "CERT-DEMO-", "full", "/learning/tracks/demo")
TRACK_WITH_PLANNED = Track("demo2", "Demo Two", "Demo iki", "🧪", "Test", (("capstone", "Capstone"),), (MODULE, PLANNED),
                           "demo2", "CERT-DM2-", "full", "/learning/tracks/demo2")

GOOD_REPORT = {
    "summary": "Admin hesabına 203.0.113.50 ünvanından brute force aparılıb, sonra uğurlu giriş və yeni servis quraşdırılıb. "
               "Hadisə true positive kimi qiymətləndirilir.",
    "scope": "WS-01 host-u, admin hesabı, 10:00–10:30 UTC, Security.evtx və Sysmon logları araşdırıldı.",
    "evidence": "Security.evtx (4625, 4624, 7045) və Sysmon event 1 toplandı.",
    "timeline": "10:00 — 4625 seriyası\n10:05 — 4624 uğurlu giriş\n10:07 — 7045 updsvc servisi",
    "iocs": "IP: 203.0.113[.]50\nServis: updsvc",
    "mitre": "T1110 — Brute Force\nT1543.003 — Windows Service",
    "severity": "High: admin hesabı ələ keçirilib və persistence qurulub, amma yayılma görünmür.",
    "findings": "Brute force uğurla nəticələnib, sonra persistence üçün servis yaradılıb.",
    "actions": "Admin hesabının parolunu dəyişin\n203.0.113.50 ünvanını firewall-da bloklayın\nupdsvc servisini silin və analiz edin\nWS-01-i izolyasiya edin",
    "conclusion": "True positive: brute force ilə hesab ələ keçirilib.",
}
