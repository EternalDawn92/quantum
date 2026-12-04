/**
 * All public-facing copy, in English and Arabic.
 * Arabic is written for readers, not translated word for word.
 * Algorithm names, standards and brand names stay in Latin script.
 */
import type { Verdict } from './crypto';

const en = {
  dir: 'ltr' as 'ltr' | 'rtl',
  switchTo: 'العربية',
  switchLabel: 'التبديل إلى العربية',
  skip: 'Skip to content',
  endorsement: 'A DeltaSense venture',
  nav: { how: 'How it works', why: 'Why now', source: 'Source', myScans: 'My scans', work: 'Work with me' },

  hero: {
    h1a: 'Your encryption',
    h1b: 'has an expiry date.',
    lede:
      'Quantum computers will break the encryption most websites rely on today. Enter a domain to see which parts of yours are at risk, and what to replace them with.',
  },

  scan: {
    label: 'Domain to scan',
    button: 'Scan domain',
    busy: 'Scanning…',
    steps: [
      'Opening a TLS connection',
      'Reading the certificate chain',
      'Classifying each algorithm',
      'Mapping findings to security controls',
      'Drafting the migration plan',
    ],
    duration: 'Usually 15 to 30 seconds.',
    idle: 'Free, no sign-up. Reads only what the domain shows the public internet.',
    privacy: 'We save each scan and its result so you can open your report later. Guests stay anonymous: scans are not linked to your IP address or identity.',
    errInvalid: 'Enter a domain name such as example.com.',
    errConnecting: 'Still connecting. Try again in a second.',
    errAuth: 'Sign-in is unavailable right now. Reload the page.',
    errExpired: 'Your session expired. Reload the page and try again.',
    errOffline: 'The scanner could not be reached. Check your connection and try again.',
    errGeneric: 'The scan could not be completed. Try again in a minute.',
    // Server messages are English; these replace them when the page is in Arabic.
    errQuota: '',
    errNoTls: '',
    errTarget: '',
  },

  specimen: {
    sampleTitle: 'What a typical website negotiates today',
    sampleSub: 'An anonymised sample. Scan a domain above to replace it with real results.',
    resultTitle: (t: string): [string, string, string] => ['What ', t, ' negotiates today'],
    resultSub: (n: number) => `${n} algorithms found in its public TLS handshake.`,
    listLabel: 'Algorithms negotiated in the TLS handshake',
    replaceWith: 'Replace with',
    openReport: 'Open the full report',
    downloadPdf: 'Download PDF',
    savedA: 'Saved to this browser’s guest session.',
    savedLink: 'Create an account',
    savedB: 'to keep it.',
  },

  verdict: {
    breaks: { label: 'Breaks', why: 'Shor’s algorithm recovers the private key.' },
    weak: { label: 'Weakened', why: 'Grover’s algorithm halves its effective strength.' },
    outdated: { label: 'Outdated', why: 'A deprecated protocol, already weak without a quantum computer.' },
    safe: { label: 'Quantum-safe', why: 'Holds up against known quantum attacks.' },
  } as Record<Verdict, { label: string; why: string }>,
  band: { breaks: 'High exposure', weak: 'Elevated exposure', outdated: 'Moderate exposure', safe: 'Low exposure' } as Record<Verdict, string>,
  role: {
    key_exchange: 'Key exchange',
    certificate: 'Certificate key',
    cipher_suite: 'Traffic cipher',
    tls_version: 'Protocol',
    other: 'Algorithm',
  } as Record<string, string>,
  roleHint: {
    key_exchange: 'Agrees the secret session key',
    certificate: 'Proves the server is who it says',
    cipher_suite: 'Encrypts every byte in transit',
    tls_version: 'The rules of the handshake',
  } as Record<string, string>,

  why: {
    title: 'The deadline is earlier than the quantum computer.',
    body:
      'Traffic recorded today can be stored and decrypted once a large enough quantum computer exists. Health records, financial data, contracts, government files: anything that must stay confidential for ten years or more is already in scope.',
    timeline: [
      {
        when: 'Aug 2024',
        what: 'NIST publishes the first post-quantum standards',
        detail: 'ML-KEM for key exchange (FIPS 203), ML-DSA and SLH-DSA for signatures (FIPS 204, 205).',
      },
      {
        when: 'Dec 2026',
        what: 'The NSA tells national security systems to speed up',
        detail:
          'Its advisory urges an immediate inventory and migration. Google, Microsoft, Apple and Cloudflare publicly back the move to the NIST algorithms the same week.',
      },
      {
        when: '2030',
        what: 'RSA and elliptic-curve keys are scheduled for deprecation',
        detail: 'Under NIST’s transition plan (IR 8547), 112-bit RSA and ECC are deprecated, then disallowed in 2035.',
      },
    ],
  },

  outputs: {
    title: 'One scan gives your security team three things to act on.',
    controlsTitle: 'Findings tied to security controls',
    controlsBody:
      'Every vulnerable algorithm is tied to the controls it puts at risk. Saudi frameworks come built in: SAMA’s Cybersecurity Framework and the NCA’s Essential Controls.',
    thAlgo: 'Algorithm',
    thSama: 'SAMA',
    thNca: 'NCA ECC',
    planTitle: 'A migration plan in the right order',
    planBody:
      'The work is scheduled along its critical path. When the scan recognises a core banking platform (Temenos T24, Oracle FLEXCUBE, Azentio iMAL) the plan is tailored to it.',
    planCaption: 'Sample plan for a banking platform',
    planWeeks: (n: number) => `${n} weeks on the critical path`,
    critical: 'Critical path',
    parallel: 'Runs in parallel',
    phases: [
      'Inventory and HSM readiness',
      'Hybrid TLS at the edge',
      'Internal service links',
      'Symmetric upgrade to AES-256',
      'Signing and certificates',
    ],
    verifyTitle: 'A report anyone can verify',
    verifyBody:
      'The PDF carries a QR code tied to a hash of the scan. Scanning it opens a public page that confirms the report is genuine and unaltered, so it can travel from the security team to management to an auditor.',
  },

  founder: {
    title: 'Built by an entrepreneur, not a cryptographer.',
    p1: (name: string) =>
      `I’m ${name}, founder of DeltaSense. I kept reading that every organisation will have to replace its encryption before quantum computers arrive, yet I couldn’t find a simple way for anyone to check where they stand today.`,
    p2: 'So I studied the NIST standards, mapped them to the controls security teams answer to, and built this working MVP to test the idea in public. If you are building in post-quantum security and want a co-founder who finds the gap and ships, I’d like to talk.',
    name: 'Khalid Majd',
    linkedin: 'Message me on LinkedIn',
    email: (e: string) => `Email ${e}`,
    github: 'Read the source on GitHub',
  },

  limits: {
    title: 'What this MVP can and cannot see',
    canTitle: 'It reads',
    cannotTitle: 'It does not reach',
    can: [
      'Every algorithm in the public TLS handshake and certificate chain',
      'Which of them Shor’s or Grover’s algorithm breaks or weakens',
      'The security controls each finding affects, including SAMA and NCA',
      'A phased migration plan, tailored when it recognises the platform',
    ],
    cannot: [
      'Internal systems, databases, HSMs or service-to-service traffic',
      'Code, firmware or stored data encrypted at rest',
      'A full cryptographic inventory, which needs access inside the organisation',
      'Regulatory sign-off. Plans are indicative and need expert review',
    ],
  },

  footer: {
    built: (name: string) => `Built by ${name}, founder of`,
    notAffiliated: 'Not affiliated with SAMA or NCA.',
    modelA: 'Vault door model by',
    modelB: ', CC BY 4.0.',
    source: 'Source',
    signIn: 'Sign in',
    linkedin: 'LinkedIn',
  },

  login: {
    titleSignup: 'Keep your scans.',
    titleLogin: 'Welcome back.',
    subGuest: 'Your guest scans move into the new account automatically, and your daily limit rises from 5 to 20 scans.',
    subSignup: 'An account saves every report and raises your daily limit from 5 to 20 scans.',
    subLogin: 'Sign in to see the reports you have saved.',
    noAccount: 'No account needed to try it.',
    guestLink: 'Scan a domain as a guest',
    formSignup: 'Create an account',
    formLogin: 'Sign in',
    email: 'Email',
    password: 'Password',
    confirm: 'Confirm password',
    mismatch: 'The two passwords don’t match.',
    creating: 'Creating account…',
    signingIn: 'Signing in…',
    submitSignup: 'Create account',
    submitLogin: 'Sign in',
    or: 'or',
    continueGuest: 'Continue as guest',
    guestNote: 'Scan any domain without an account. 5 scans a day.',
    haveAccount: 'Already have an account? ',
    newHere: 'New here? ',
    toLogin: 'Sign in',
    toSignup: 'Create an account',
    errors: {
      'auth/invalid-credential': 'That email and password don’t match. Check both and try again.',
      'auth/user-not-found': 'There is no account for this email. Create one instead.',
      'auth/wrong-password': 'That password is incorrect.',
      'auth/email-already-in-use': 'An account already uses this email. Sign in instead.',
      'auth/credential-already-in-use': 'An account already uses this email. Sign in instead.',
      'auth/weak-password': 'Use a password of at least 6 characters.',
      'auth/invalid-email': 'Enter a valid email address.',
      'auth/too-many-requests': 'Too many attempts. Wait a few minutes and try again.',
      default: 'Sign-in failed. Try again.',
    } as Record<string, string>,
  },
};

export type Dict = typeof en;

const ar: Dict = {
  dir: 'rtl',
  switchTo: 'English',
  switchLabel: 'Switch to English',
  skip: 'تخطَّ إلى المحتوى',
  endorsement: 'أحد مشاريع DeltaSense',
  nav: { how: 'كيف يعمل', why: 'لماذا الآن', source: 'الكود المصدري', myScans: 'فحوصاتي', work: 'لنعمل معًا' },

  hero: {
    h1a: 'لتشفيرك',
    h1b: 'تاريخ انتهاء.',
    lede:
      'ستكسر الحواسيب الكمّية التشفير الذي تعتمد عليه معظم المواقع اليوم. أدخل نطاقك لترى أيّ أجزاء تشفيرك في خطر، وما الذي يجب أن يحلّ محلها.',
  },

  scan: {
    label: 'النطاق المراد فحصه',
    button: 'افحص النطاق',
    busy: 'جارٍ الفحص…',
    steps: [
      'فتح اتصال TLS',
      'قراءة سلسلة الشهادات',
      'تصنيف كل خوارزمية',
      'ربط النتائج بالضوابط الأمنية',
      'إعداد خطة الانتقال',
    ],
    duration: 'يستغرق عادةً من 15 إلى 30 ثانية.',
    idle: 'مجاني ودون تسجيل. يقرأ فقط ما يعرضه النطاق للإنترنت العام.',
    privacy: 'نحفظ كل فحص ونتيجته لتتمكن من فتح تقريرك لاحقًا. الزائر غير المسجّل يبقى مجهول الهوية: لا نربط الفحوصات بعنوان IP أو بهويتك.',
    errInvalid: 'أدخل اسم نطاق مثل example.com.',
    errConnecting: 'ما زال الاتصال قيد الإعداد. حاول بعد ثانية.',
    errAuth: 'تسجيل الدخول غير متاح حاليًا. أعد تحميل الصفحة.',
    errExpired: 'انتهت جلستك. أعد تحميل الصفحة وحاول مجددًا.',
    errOffline: 'تعذّر الوصول إلى الماسح. تحقّق من اتصالك وحاول مجددًا.',
    errGeneric: 'تعذّر إكمال الفحص. حاول مرة أخرى بعد دقيقة.',
    errQuota: 'بلغت حدّ الفحوصات اليومي. أنشئ حسابًا مجانيًا لرفع الحد.',
    errNoTls: 'تعذّر فتح اتصال TLS بهذا النطاق. تأكد أنه يعمل عبر HTTPS، وجرّبه مع www أو بدونها.',
    errTarget: 'لا يمكن فحص هذا العنوان. أدخل نطاقًا عامًا مثل example.com.',
  },

  specimen: {
    sampleTitle: 'التشفير الذي يستخدمه موقع نموذجي اليوم',
    sampleSub: 'عيّنة مجهولة الهوية. افحص نطاقًا في الأعلى لتظهر نتائجه الحقيقية هنا.',
    resultTitle: (t: string): [string, string, string] => ['التشفير الذي يستخدمه ', t, ' اليوم'],
    resultSub: (n: number) => `عُثر على ${n} خوارزميات في مصافحة TLS العامة.`,
    listLabel: 'الخوارزميات المستخدمة في مصافحة TLS',
    replaceWith: 'استبدله بـ',
    openReport: 'افتح التقرير الكامل',
    downloadPdf: 'تنزيل PDF',
    savedA: 'حُفظ في جلسة الزائر على هذا المتصفح.',
    savedLink: 'أنشئ حسابًا',
    savedB: 'للاحتفاظ به.',
  },

  verdict: {
    breaks: { label: 'يُكسر', why: 'خوارزمية شور تستعيد المفتاح الخاص.' },
    weak: { label: 'يضعف', why: 'خوارزمية غروفر تخفض قوته الفعلية إلى النصف.' },
    outdated: { label: 'متقادم', why: 'بروتوكول مُهمَل، ضعيف حتى دون حاسوب كمّي.' },
    safe: { label: 'آمن كمّيًا', why: 'يصمد أمام الهجمات الكمّية المعروفة.' },
  },
  band: { breaks: 'انكشاف مرتفع', weak: 'انكشاف مرتفع نسبيًا', outdated: 'انكشاف متوسط', safe: 'انكشاف منخفض' },
  role: {
    key_exchange: 'تبادل المفاتيح',
    certificate: 'مفتاح الشهادة',
    cipher_suite: 'تشفير البيانات المنقولة',
    tls_version: 'البروتوكول',
    other: 'خوارزمية',
  },
  roleHint: {
    key_exchange: 'يتّفق على مفتاح الجلسة السري',
    certificate: 'يُثبت أن الخادم هو من يدّعي',
    cipher_suite: 'يشفّر كل بايت أثناء النقل',
    tls_version: 'قواعد المصافحة',
  },

  why: {
    title: 'الموعد النهائي يسبق الحاسوب الكمّي.',
    body:
      'يمكن تسجيل البيانات المنقولة اليوم وتخزينها، ثم فكّ تشفيرها حين يظهر حاسوب كمّي قوي بما يكفي. السجلات الصحية والبيانات المالية والعقود والملفات الحكومية: كل ما يجب أن يبقى سريًا عشر سنوات أو أكثر معرّض للخطر من الآن.',
    timeline: [
      {
        when: 'أغسطس 2024',
        what: 'المعهد الأمريكي للمعايير (NIST) ينشر أولى معايير التشفير ما بعد الكمّي',
        detail: 'معيار ML-KEM لتبادل المفاتيح وفق FIPS 203، ومعيارا ML-DSA وSLH-DSA للتوقيعات وفق FIPS 204 وFIPS 205.',
      },
      {
        when: 'ديسمبر 2026',
        what: 'وكالة الأمن القومي الأمريكية تطالب بالتسريع',
        detail:
          'دعا تنبيهها إلى جرد فوري للتشفير وبدء الانتقال. وفي الأسبوع نفسه أعلنت Google وMicrosoft وApple وCloudflare دعمها للانتقال إلى خوارزميات NIST.',
      },
      {
        when: '2030',
        what: 'موعد إيقاف مفاتيح RSA والمنحنيات الإهليلجية',
        detail: 'وفق خطة NIST للانتقال، الوثيقة IR 8547، تُوقَف مفاتيح RSA وECC بقوة 112 بت، ثم تُمنع كليًا في 2035.',
      },
    ],
  },

  outputs: {
    title: 'فحص واحد يمنح فريقك الأمني ثلاثة أمور يبدأ بها.',
    controlsTitle: 'نتائج مرتبطة بالضوابط الأمنية',
    controlsBody:
      'كل خوارزمية معرّضة للخطر مربوطة بالضوابط التي تهددها. والأطر السعودية مدمجة: إطار الأمن السيبراني من البنك المركزي السعودي (ساما)، والضوابط الأساسية للأمن السيبراني من الهيئة الوطنية للأمن السيبراني.',
    thAlgo: 'الخوارزمية',
    thSama: 'ساما',
    thNca: 'ضوابط الهيئة',
    planTitle: 'خطة انتقال بالترتيب الصحيح',
    planBody:
      'يُجدوَل العمل وفق مساره الحرج. وحين يتعرّف الفحص على نظام مصرفي أساسي (Temenos T24 أو Oracle FLEXCUBE أو Azentio iMAL) تُفصَّل الخطة عليه.',
    planCaption: 'خطة نموذجية لمنصة مصرفية',
    planWeeks: (n: number) => `${n} أسبوعًا على المسار الحرج`,
    critical: 'المسار الحرج',
    parallel: 'يجري بالتوازي',
    phases: [
      'الجرد وجاهزية وحدات HSM',
      'TLS هجين على الحافة',
      'روابط الخدمات الداخلية',
      'الترقية إلى AES-256',
      'التوقيع والشهادات',
    ],
    verifyTitle: 'تقرير يمكن لأي شخص التحقق منه',
    verifyBody:
      'يحمل ملف PDF رمز QR مرتبطًا ببصمة الفحص. مسحه يفتح صفحة عامة تؤكد أن التقرير أصلي ولم يُعدَّل، فيمكن تداوله من الفريق الأمني إلى الإدارة إلى المدقق.',
  },

  founder: {
    title: 'بناه رائد أعمال، ليس خبير تشفير.',
    p1: (name: string) =>
      `أنا ${name}، مؤسس DeltaSense. ظللت أقرأ أن كل جهة ستضطر إلى استبدال تشفيرها قبل وصول الحواسيب الكمّية، ومع ذلك لم أجد طريقة بسيطة تتيح لأي شخص أن يعرف أين يقف اليوم.`,
    p2: 'فدرستُ معايير NIST، وربطتها بالضوابط التي تلتزم بها فرق الأمن، وبنيت هذا النموذج الأولي العامل لأختبر الفكرة علنًا. إن كنت تعمل في الأمن ما بعد الكمّي وتبحث عن شريك مؤسس يكتشف الفجوة وينفّذ، يسعدني أن نتحدث.',
    name: 'خالد مجد',
    linkedin: 'راسلني على LinkedIn',
    email: () => 'راسلني عبر البريد',
    github: 'اطّلع على الكود في GitHub',
  },

  limits: {
    title: 'ما يراه هذا النموذج الأولي وما لا يراه',
    canTitle: 'يقرأ',
    cannotTitle: 'لا يصل إلى',
    can: [
      'كل خوارزمية في مصافحة TLS العامة وسلسلة الشهادات',
      'أيّها تكسره خوارزمية شور أو تُضعفه خوارزمية غروفر',
      'الضوابط الأمنية التي تمسّها كل نتيجة، ومنها ضوابط ساما والهيئة',
      'خطة انتقال على مراحل، مفصّلة حين يتعرّف على المنصة',
    ],
    cannot: [
      'الأنظمة الداخلية وقواعد البيانات ووحدات HSM والاتصال بين الخدمات',
      'الشيفرة والبرامج الثابتة والبيانات المخزّنة المشفّرة',
      'جردًا كاملًا للتشفير، فذلك يتطلب وصولًا من داخل الجهة',
      'اعتمادًا تنظيميًا. الخطط استرشادية وتحتاج إلى مراجعة خبير',
    ],
  },

  footer: {
    built: (name: string) => `بناه ${name}، مؤسس`,
    notAffiliated: 'لا ارتباط له بساما أو الهيئة الوطنية للأمن السيبراني.',
    modelA: 'نموذج باب الخزنة من',
    modelB: '، برخصة CC BY 4.0.',
    source: 'الكود المصدري',
    signIn: 'تسجيل الدخول',
    linkedin: 'LinkedIn',
  },

  login: {
    titleSignup: 'احتفظ بفحوصاتك.',
    titleLogin: 'مرحبًا بعودتك.',
    subGuest: 'تنتقل فحوصاتك كزائر إلى الحساب الجديد تلقائيًا، ويرتفع حدّك اليومي من 5 إلى 20 فحصًا.',
    subSignup: 'يحفظ الحساب كل تقرير، ويرفع حدّك اليومي من 5 إلى 20 فحصًا.',
    subLogin: 'سجّل الدخول لترى التقارير التي حفظتها.',
    noAccount: 'لا حاجة إلى حساب للتجربة.',
    guestLink: 'افحص نطاقًا كزائر',
    formSignup: 'إنشاء حساب',
    formLogin: 'تسجيل الدخول',
    email: 'البريد الإلكتروني',
    password: 'كلمة المرور',
    confirm: 'تأكيد كلمة المرور',
    mismatch: 'كلمتا المرور غير متطابقتين.',
    creating: 'جارٍ إنشاء الحساب…',
    signingIn: 'جارٍ تسجيل الدخول…',
    submitSignup: 'أنشئ الحساب',
    submitLogin: 'سجّل الدخول',
    or: 'أو',
    continueGuest: 'المتابعة كزائر',
    guestNote: 'افحص أي نطاق دون حساب. 5 فحوصات يوميًا.',
    haveAccount: 'لديك حساب؟ ',
    newHere: 'جديد هنا؟ ',
    toLogin: 'سجّل الدخول',
    toSignup: 'أنشئ حسابًا',
    errors: {
      'auth/invalid-credential': 'البريد وكلمة المرور غير متطابقين. تحقّق منهما وحاول مجددًا.',
      'auth/user-not-found': 'لا يوجد حساب بهذا البريد. أنشئ حسابًا جديدًا.',
      'auth/wrong-password': 'كلمة المرور غير صحيحة.',
      'auth/email-already-in-use': 'هذا البريد مستخدم في حساب آخر. سجّل الدخول بدلًا من ذلك.',
      'auth/credential-already-in-use': 'هذا البريد مستخدم في حساب آخر. سجّل الدخول بدلًا من ذلك.',
      'auth/weak-password': 'استخدم كلمة مرور من 6 أحرف على الأقل.',
      'auth/invalid-email': 'أدخل بريدًا إلكترونيًا صحيحًا.',
      'auth/too-many-requests': 'محاولات كثيرة. انتظر بضع دقائق وحاول مجددًا.',
      default: 'تعذّر تسجيل الدخول. حاول مجددًا.',
    },
  },
};

export const DICT = { en, ar };
export type Lang = keyof typeof DICT;
