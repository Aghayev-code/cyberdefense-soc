import type { ReactNode } from 'react'

/** Onboarding copy. UI text is English; mentor explanations are available in Azerbaijani. */
export interface MentorText {
  en: ReactNode
  az: ReactNode
}

export const MENTOR_WELCOME: MentorText = {
  en: (
    <>
      <p>
        Welcome aboard. I'm Michael, and I'll be your mentor during your first months on the team. I review Tier 1
        investigations, so you'll be hearing from me after every verdict you submit.
      </p>
      <p>
        One thing up front: nobody expects you to know everything. What I do expect is that every decision you make is
        backed by evidence you can point to. "It looked suspicious" is not a finding. "The same source IP failed 40
        logons against 12 accounts in 5 minutes" is.
      </p>
    </>
  ),
  az: (
    <>
      <p>
        Xoş gəlmisən. Mən Michael-am və ilk aylarında sənin mentorun olacağam. Tier 1 analitiklərin araşdırmalarını mən
        yoxlayıram, ona görə də hər <i>verdict</i> təqdim etdikdən sonra məndən rəy alacaqsan.
      </p>
      <p>
        Əvvəlcədən bir şeyi deyim: heç kim səndən hər şeyi bilməyini gözləmir. Gözlədiyim odur ki, verdiyin hər qərar
        göstərə biləcəyin sübutlara (<i>evidence</i>) əsaslansın. "Şübhəli görünürdü" — bu, nəticə (<i>finding</i>)
        deyil. "Eyni <i>source IP</i> 5 dəqiqə ərzində 12 hesaba qarşı 40 uğursuz giriş cəhdi edib" — bu, nəticədir.
      </p>
    </>
  ),
}

export const MENTOR_ROLE: MentorText = {
  en: (
    <p>
      As Tier 1 you are the first set of eyes on every alert. Your job is not to "close tickets fast". It is to decide,
      with evidence, whether an alert is real, whether it matters, and whether it needs Tier 2. Escalating something
      that clearly doesn't need it wastes Tier 2 time; failing to escalate a real compromise is far worse. When in
      doubt, document what you found and ask me.
    </p>
  ),
  az: (
    <p>
      Tier 1 analitik kimi hər <i>alert</i>-ə ilk baxan sənsən. Sənin işin "ticket-ləri tez bağlamaq" deyil. Sənin
      işin sübutlara əsaslanaraq qərar verməkdir: <i>alert</i> realdırmı, əhəmiyyətlidirmi və Tier 2-yə ötürülməlidirmi
      (<i>escalation</i>). Açıq-aydın lazım olmayan şeyi <i>escalate</i> etmək Tier 2-nin vaxtını aparır; real bir
      kompromisi <i>escalate</i> etməmək isə daha pisdir. Əmin olmayanda tapdıqlarını sənədləşdir və məndən soruş.
    </p>
  ),
}

export const MENTOR_WORKFLOW: MentorText = {
  en: (
    <>
      <p>
        Keep this chain in your head; every module in the console sits somewhere on it. Most raw logs never become
        alerts, most alerts never become incidents, and that is normal: a healthy SOC filters noise at every step.
      </p>
      <p>
        Your main work happens between <b>Alert</b> and <b>Investigation</b>. You'll decide whether an investigation
        becomes an incident, and you'll document it well enough that someone else could follow your reasoning.
      </p>
    </>
  ),
  az: (
    <>
      <p>
        Bu zənciri yadda saxla; konsoldakı hər modul onun hansısa mərhələsinə aiddir. <i>Raw log</i>-ların çoxu heç vaxt{' '}
        <i>alert</i>-ə çevrilmir, <i>alert</i>-lərin çoxu da <i>incident</i>-ə çevrilmir — bu normaldır. Sağlam SOC hər
        mərhələdə "səs-küyü" (<i>noise</i>) süzür.
      </p>
      <p>
        Sənin əsas işin <b>Alert</b> ilə <b>Investigation</b> arasında baş verir. Araşdırmanın <i>incident</i>-ə
        çevrilib-çevrilməyəcəyinə sən qərar verəcəksən və bunu elə sənədləşdirəcəksən ki, başqası da sənin
        məntiqini izləyə bilsin.
      </p>
    </>
  ),
}

export const MENTOR_POLICY: MentorText = {
  en: (
    <p>
      This lab mirrors our production SOC, but everything in it is synthetic. We study attacker behaviour to detect it,
      never to reproduce it. If you ever see something that looks like a real credential or a real external system,
      stop and report it to me. That reflex matters more in a real SOC than any technical skill.
    </p>
  ),
  az: (
    <p>
      Bu laboratoriya bizim real SOC mühitimizi təqlid edir, amma buradakı hər şey sintetikdir (<i>synthetic data</i>).
      Hücumçu davranışını onu aşkar etmək üçün öyrənirik, heç vaxt təkrarlamaq üçün yox. Real <i>credential</i> və ya
      real xarici sistemə bənzəyən bir şey görsən, dayan və mənə xəbər ver. Real SOC-da bu refleks istənilən texniki
      bacarıqdan daha vacibdir.
    </p>
  ),
}

export const MENTOR_PROFILE_SETUP: MentorText = {
  en: (
    <p>
      Tell me a bit about your background so I can pitch my explanations at the right level. You can change these
      settings later from your profile.
    </p>
  ),
  az: (
    <p>
      Keçmiş təcrübən barədə bir az məlumat ver ki, izahlarımı sənin səviyyənə uyğunlaşdıra bilim. Bu parametrləri
      sonra profilindən dəyişə bilərsən.
    </p>
  ),
}

export const RESPONSIBILITIES = [
  { title: 'Monitor the alert queue', text: 'Watch incoming alerts during your shift and acknowledge them within SLA.' },
  { title: 'Triage alerts', text: 'Assess severity, context and affected assets to decide what needs attention first.' },
  { title: 'Analyze logs', text: 'Review Windows, Linux, firewall, network, application and web server logs related to an alert.' },
  { title: 'Collect and document evidence', text: 'Preserve the events that support your conclusion, with chain of custody.' },
  { title: 'Reach a justified verdict', text: 'Classify alerts as True Positive, False Positive, Benign Positive or Inconclusive, with justification.' },
  { title: 'Escalate appropriately', text: 'Hand confirmed or high-risk activity to Tier 2 using the escalation criteria.' },
  { title: 'Hand over cleanly', text: 'Write shift handover notes so unresolved work is never lost between shifts.' },
]

export const NOT_YOUR_ROLE = [
  'Taking containment actions on production systems without Tier 2 approval',
  'Interacting with, scanning or probing external or attacker infrastructure',
  'Executing suspicious files, scripts or payloads',
  'Closing alerts without documenting the reason',
]

export const WORKFLOW_DETAILS: { stage: string; text: string }[] = [
  { stage: 'Raw Log', text: 'Original records from endpoints, servers, firewalls and applications, preserved unchanged.' },
  { stage: 'Normalized Event', text: 'Parsed into a common schema (timestamp, source, user, host, action...) so different sources can be compared.' },
  { stage: 'Detection Rule', text: 'Logic that looks for suspicious patterns across events, with thresholds and time windows.' },
  { stage: 'Alert', text: 'Raised when a rule matches. An alert is a question, not a conclusion.' },
  { stage: 'Investigation', text: 'An analyst gathers context and evidence to answer that question.' },
  { stage: 'Incident', text: 'Declared when an investigation confirms a security-relevant event that needs response.' },
  { stage: 'Case', text: 'The formal record bringing alerts, incidents, evidence and decisions together.' },
  { stage: 'Report', text: 'A professional write-up of what happened, what was found and what should be done.' },
]

export const LAB_POLICY_RULES = [
  'All logs, events, users, hosts and IP addresses in this platform are synthetic or authorized lab data.',
  'The platform is for defensive analysis only. It never executes malware, performs attacks or scans external systems.',
  'I will not upload real production logs, personal data or credentials that I am not authorized to use.',
  'I will not use techniques learned here against any system without explicit written authorization.',
  'My actions in the platform (sign-ins, profile changes, evidence handling, decisions) are recorded in an audit trail.',
]

export const EXPERIENCE_LEVELS = [
  { value: 'new_to_it', label: 'New to IT and security' },
  { value: 'it_background', label: 'IT background (helpdesk, sysadmin, networking)' },
  { value: 'security_student', label: 'Security student or certification track' },
  { value: 'some_soc_experience', label: 'Some SOC or security operations experience' },
] as const
