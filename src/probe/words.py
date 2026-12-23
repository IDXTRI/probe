"""Every sentence, in English and Arabic. Rule -> (title, why it matters, what to do), each a (en, ar) pair.

One word is missing on purpose: no result is ever called "safe". A test checks that it stays missing.
"""
from __future__ import annotations

from .model import Finding

Pair = tuple[str, str]

DONT: Pair = ("Do not install it. If you already did, change the passwords and keys that were on this computer.",
              "لا تثبّتها. وإن كنت قد ثبّتها، فغيّر كلمات المرور والمفاتيح التي كانت على هذا الجهاز.")
READ: Pair = ("Read the marked line. If you cannot tell why the package needs it, choose another one.",
              "اقرأ السطر المحدد. وإن لم تفهم سبب حاجة الحزمة إليه، فاختر حزمة أخرى.")
MAKER: Pair = ("Only the maker can fix this. Check for a newer version, and if there is none, ask support about it.",
               "لا يستطيع إصلاح هذا إلا الشركة المصنّعة. ابحث عن إصدار أحدث، وإن لم تجد فاسأل الدعم الفني.")
OFF: Pair = ("Turn it off in the device's settings. If there is no switch for it, keep the device on a separate guest network.",
             "أوقفها من إعدادات الجهاز. وإن لم تجد خيارًا لذلك، فضع الجهاز على شبكة ضيوف منفصلة.")
CHANGE: Pair = ("Change this password in the device's settings today. If it cannot be changed, do not let the device reach the internet.",
                "غيّر كلمة المرور هذه من إعدادات الجهاز اليوم. وإن تعذّر تغييرها، فلا تسمح للجهاز بالوصول إلى الإنترنت.")

RULES: dict[str, tuple[Pair, Pair, Pair]] = {
    # packages
    "secret-theft": (("Sends your saved logins or keys away", "ترسل كلمات مرورك أو مفاتيحك المحفوظة إلى الخارج"),
                     ("It reads a private file and passes the content to a network call.", "تقرأ ملفًا خاصًا ثم تمرر محتواه إلى اتصال بالشبكة."), DONT),
    "env-theft": (("Sends all your environment variables away", "ترسل كل متغيرات البيئة في جهازك إلى الخارج"),
                  ("Environment variables often hold tokens and passwords. This code collects all of them and sends them over the network.",
                   "تحتوي متغيرات البيئة غالبًا على رموز دخول وكلمات مرور. هذا الكود يجمعها كلها ويرسلها عبر الشبكة."), DONT),
    "secret-near-net": (("Looks at a private file and also uses the network", "تفتح ملفًا خاصًا وتستخدم الشبكة أيضًا"),
                        ("The same code mentions {what} and connects to the internet. We did not see the content being sent.",
                         "الكود نفسه يذكر ملفًا خاصًا ({what}) ويتصل بالإنترنت. لم نرَ المحتوى وهو يُرسل."), READ),
    "key-sent": (("Uses one of your keys while installing", "تستخدم أحد مفاتيحك أثناء التثبيت"),
                 ("A key from your environment goes into a network call before you have used the package.", "يدخل مفتاح من بيئة جهازك في اتصال بالشبكة قبل أن تستخدم الحزمة."), READ),
    "hidden-code": (("Unpacks hidden code and runs it", "تفك كودًا مخفيًا ثم تشغّله"),
                    ("The real instructions are encoded so a reader cannot see them.", "التعليمات الحقيقية مشفّرة بحيث لا يراها من يقرأ الكود."), DONT),
    "hidden-command": (("Runs a hidden command", "تشغّل أمرًا مخفيًا"),
                       ("The command is encoded so it does not appear in the code.", "الأمر مشفّر حتى لا يظهر في الكود."), DONT),
    "hidden-text": (("Contains encoded text that looks like code or an address", "فيها نص مشفّر يشبه كودًا أو عنوانًا"),
                    ("Normal packages rarely hide code or web addresses.", "نادرًا ما تخفي الحزم العادية كودًا أو عناوين."), READ),
    "downloads-runs": (("Downloads code and runs it straight away", "تنزّل كودًا وتشغّله فورًا"),
                       ("Whoever controls that address decides what runs on your computer, and can change it at any time.",
                        "من يملك ذلك العنوان يقرر ما يعمل على جهازك، ويستطيع تغييره في أي وقت."), DONT),
    "downloads-program": (("Downloads something during installation and starts a program", "تنزّل شيئًا أثناء التثبيت وتشغّل برنامجًا"),
                          ("Some well-known tools fetch their program this way. So do attacks.", "بعض الأدوات المعروفة تجلب برنامجها بهذه الطريقة، وكذلك تفعل الهجمات."),
                          ("Check that the address belongs to the project before you install.", "تأكد أن العنوان يعود للمشروع نفسه قبل التثبيت.")),
    "runs-data": (("Runs instructions taken from a data file", "تشغّل تعليمات مأخوذة من ملف بيانات"),
                  ("The code sits in a file that looks like settings, text or an image, where nobody expects a program.", "الكود موجود في ملف يبدو كإعدادات أو نص أو صورة، حيث لا يتوقع أحد وجود برنامج."), READ),
    "disguised-call": (("Hides which function it calls", "تخفي الوظيفة التي تستدعيها"),
                       ("The name {what} is put together from pieces, so a search does not find it.", "الاسم {what} مركّب من أجزاء حتى لا يعثر عليه البحث."), READ),
    "split-address": (("Hides an address by cutting it in two", "تخفي عنوانًا بتقطيعه إلى جزأين"),
                      ("Together the pieces say {host}.", "الأجزاء معًا تعطي {host}."), READ),
    "calls-home": (("Uses the network during installation", "تستخدم الشبكة أثناء التثبيت"),
                   ("Some packages download a part of themselves here. Others report that you installed them.", "بعض الحزم تنزّل هنا جزءًا منها، وبعضها يبلّغ بأنك ثبّتها."), READ),
    "form-copy": (("Sends what visitors type to a fixed address", "ترسل ما يكتبه الزوار إلى عنوان ثابت"),
                  ("On a page that uses this package, passwords and card numbers could be copied too.", "في أي صفحة تستخدم هذه الحزمة قد تُنسخ كلمات المرور وأرقام البطاقات أيضًا."), READ),
    "waits-for-date": (("Checks the date before it acts", "تتحقق من التاريخ قبل أن تعمل"),
                       ("Code that nobody asked to run behaves differently on certain days. Some attacks wait like this.", "كود لم يطلب أحد تشغيله يتصرف بشكل مختلف في أيام معينة. بعض الهجمات تنتظر هكذا."), READ),
    "wallet-match": (("Looks for crypto wallet addresses of several currencies", "تبحث عن عناوين محافظ رقمية لعدة عملات"),
                     ("That is normal in a wallet or a search tool. Elsewhere it can be the first step to swapping the address.", "هذا طبيعي في محفظة أو أداة بحث. في غير ذلك قد يكون أول خطوة لتبديل العنوان."), READ),
    "logins-sent": (("Sends a whole login file to the internet", "ترسل ملف تسجيل دخول كاملًا إلى الإنترنت"),
                    ("A program normally sends one login to its own service, not the whole file.", "يرسل البرنامج عادةً بيانات دخول واحدة إلى خدمته، وليس الملف كله."), READ),
    "carries-code": (("Opens a file format that can carry code", "تفتح صيغة ملفات قد تحمل كودًا"),
                     ("With {what}, opening a file from a stranger can run it.", "عند استخدام {what} قد يؤدي فتح ملف من شخص غريب إلى تشغيله."),
                     ("Open only files from people you trust.", "افتح فقط ملفات من أشخاص تثق بهم.")),
    "wallet-watch": (("Watches the clipboard for crypto addresses", "تراقب الحافظة بحثًا عن عناوين عملات رقمية"),
                     ("Attacks do this to replace the address you copied with their own.", "تفعل الهجمات هذا لاستبدال العنوان الذي نسخته بعنوانها."), READ),
    "pipe-to-shell": (("Downloads a script and runs it unseen", "تنزّل سكربت وتشغّله دون أن تراه"),
                      ("The script never passes through the registry, so nobody can check it.", "هذا السكربت لا يمر بالمستودع، فلا يستطيع أحد فحصه."), DONT),
    "reverse-shell": (("Opens a remote control line to a stranger", "تفتح خط تحكم عن بُعد لشخص غريب"),
                      ("It connects a command window to the network, so someone else can type commands on the device.",
                       "تربط نافذة الأوامر بالشبكة، فيستطيع شخص آخر كتابة أوامر على الجهاز."), DONT),
    "autostart": (("Makes something start by itself", "تجعل شيئًا يعمل تلقائيًا"),
                  ("It writes to a place that runs programs automatically: {what}.", "تكتب في مكان يشغّل البرامج تلقائيًا: {what}."), READ),
    "startup-file": (("Runs every time Python starts", "تعمل كلما بدأ بايثون"),
                     ("The file {what} runs even if you never use the package.", "الملف {what} يعمل حتى لو لم تستخدم الحزمة أبدًا."), READ),
    "drop-host": (("Talks to an anonymous drop service", "تتصل بخدمة استقبال مجهولة"),
                  ("{host} accepts data from anyone. Attacks often send stolen data to places like it.", "{host} يستقبل البيانات من أي أحد، وكثيرًا ما ترسل الهجمات البيانات المسروقة إلى أماكن مثله."), DONT),
    "raw-address": (("Connects to a bare number address", "تتصل بعنوان رقمي مجرد"),
                    ("{host} has no name, so you cannot tell who owns it.", "{host} بلا اسم، فلا يمكنك معرفة صاحبه."), READ),
    "odd-host": (("Connects to an unusual address while installing", "تتصل بعنوان غير معتاد أثناء التثبيت"),
                 ("{host} uses a name ending that is cheap and often abused.", "{host} ينتهي بامتداد رخيص يكثر استغلاله."), READ),
    "fingerprint": (("Reports who and where you are during installation", "ترسل معلومات عنك وعن جهازك أثناء التثبيت"),
                    ("It sends your computer or user name over the network.", "ترسل اسم جهازك أو اسم المستخدم عبر الشبكة."), READ),
    "spreads": (("Publishes packages from your account", "تنشر حزمًا من حسابك"),
                ("Publishing during installation is how a worm copies itself into other people's packages.", "النشر أثناء التثبيت هو الطريقة التي تنسخ بها الدودة نفسها إلى حزم الآخرين."), DONT),
    "secret-hunt": (("Searches your disk for passwords", "تبحث في قرصك عن كلمات المرور"),
                    ("It starts a secret-scanning tool on your files.", "تشغّل أداة بحث عن الأسرار على ملفاتك."), DONT),
    "destroys": (("Deletes your files", "تحذف ملفاتك"), ("The command targets the home folder or the whole disk: {what}.", "الأمر يستهدف المجلد الرئيسي أو القرص كله: {what}."), DONT),
    "key-logger": (("Records what you type", "تسجّل ما تكتبه"), ("It listens to every key press in every program.", "تستمع إلى كل ضغطة مفتاح في كل البرامج."), DONT),
    "watches": (("Sends your clipboard or screen away", "ترسل محتوى الحافظة أو الشاشة إلى الخارج"),
                ("It reads what you copied or what is on the screen and passes it to a network call.", "تقرأ ما نسخته أو ما يظهر على الشاشة وتمرره إلى اتصال بالشبكة."), DONT),
    "wallet-swap": (("Can swap the address of a money transfer", "قد تبدّل عنوان تحويل الأموال"),
                    ("It carries a list of crypto addresses and takes over the page's network functions.", "تحمل قائمة عناوين عملات رقمية وتسيطر على وظائف الشبكة في الصفحة."), DONT),
    "invisible-code": (("Contains invisible characters in a row", "فيها سلسلة من الأحرف غير المرئية"),
                       ("{count} characters that no editor shows. They can carry a hidden program.", "{count} حرفًا لا يظهره أي محرر، وقد تحمل برنامجًا مخفيًا."), DONT),
    "reorder": (("The code reads differently from how it runs", "الكود يُقرأ بغير ما يعمل به"),
                ("A hidden character changes the order of the letters you see.", "حرف مخفي يغيّر ترتيب الحروف التي تراها."), READ),
    "scrambled": (("The code was scrambled on purpose", "الكود مبعثر عمدًا"),
                  ("Shortened code is normal. This was run through a tool that makes code hard to understand.", "اختصار الكود أمر عادي، لكن هذا مرّ بأداة تجعل فهمه صعبًا."), READ),
    "pushed-aside": (("Code is pushed far off the screen", "كود مدفوع بعيدًا خارج الشاشة"),
                     ("A long run of spaces hides it from anyone reading the file.", "مسافات طويلة تخفيه عمّن يقرأ الملف."), DONT),
    "install-script": (("Runs its own script during installation", "تشغّل سكربت خاصًا أثناء التثبيت"),
                       ("Many normal packages do this. It is also where most attacks start.", "كثير من الحزم العادية تفعل هذا، وهو أيضًا المكان الذي تبدأ منه معظم الهجمات."),
                       ("You can install without it: npm install --ignore-scripts", "يمكنك التثبيت بدونه: npm install --ignore-scripts")),
    "outside-registry": (("Pulls in code from outside the registry", "تجلب كودًا من خارج المستودع"),
                         ("{what} comes straight from an address, so its content can change without a new version.", "{what} يأتي مباشرة من عنوان، فقد يتغير محتواه دون إصدار جديد."), READ),
    "look-alike": (("The name is one letter away from a famous package", "الاسم يختلف بحرف واحد عن حزمة مشهورة"),
                   ("This is {what}. Did you mean {other}?", "هذه {what}. هل كنت تقصد {other}؟"), ("Check the spelling before you install.", "تأكد من كتابة الاسم قبل التثبيت.")),
    "escapes": (("Tries to write files outside its folder", "تحاول كتابة ملفات خارج مجلدها"),
                ("A careless unpacking tool would put this file somewhere else on your disk.", "أداة فك غير حذرة ستضع هذا الملف في مكان آخر على قرصك."),
                ("Do not unpack it with another tool.", "لا تفك ضغطه بأداة أخرى.")),
    "too-large": (("Unpacks to far more than its size", "حجمها بعد الفك أكبر بكثير من حجمها"),
                  ("We stopped at our limit ({what}). Some files are made to fill a disk.", "توقفنا عند حدّنا ({what}). بعض الملفات مصممة لملء القرص."), READ),
    "eicar": (("Contains the antivirus test text", "فيها نص اختبار مضادات الفيروسات"),
              ("EICAR is a harmless text that every antivirus reports on purpose.", "نص EICAR غير ضار، وتبلّغ عنه كل برامج الحماية عمدًا."),
              ("Nothing to fix. It shows that the check works.", "لا شيء يحتاج إصلاحًا. هذا يبيّن أن الفحص يعمل.")),
    # firmware
    "default-password": (("The password for “{user}” is one everyone knows", "كلمة مرور «{user}» يعرفها الجميع"),
                         ("It is “{word}”. Automatic attacks try this first.", "إنها «{word}»، وهي أول ما تجربه الهجمات الآلية."), CHANGE),
    "no-password": (("“{user}” can log in without a password", "يستطيع «{user}» الدخول بلا كلمة مرور"),
                    ("Anyone who reaches a login screen gets in.", "كل من يصل إلى شاشة الدخول يستطيع الدخول."), CHANGE),
    "built-in-password": (("Every device of this model has the same password for “{user}”", "كل أجهزة هذا الطراز لها كلمة المرور نفسها لحساب «{user}»"),
                          ("The password is stored in the firmware. We could not guess it, but others have time to try.", "كلمة المرور مخزنة داخل النظام. لم نستطع تخمينها، لكن لدى غيرنا وقتًا للمحاولة."), CHANGE),
    "old-hash": (("The password for “{user}” is stored in an old, weak way", "كلمة مرور «{user}» محفوظة بطريقة قديمة وضعيفة"),
                 ("A normal computer can try millions of guesses per second against it.", "يستطيع حاسوب عادي تجربة ملايين التخمينات في الثانية عليها."), MAKER),
    "second-root": (("A second account, “{user}”, has full control", "حساب ثانٍ باسم «{user}» له تحكم كامل"),
                    ("It has the same rights as the main administrator but does not look like one.", "له صلاحيات المدير الرئيسي نفسها لكنه لا يبدو كذلك."), MAKER),
    "private-key": (("A private key is inside the firmware", "يوجد مفتاح خاص داخل النظام"),
                    ("Everyone who downloads this firmware has the same key and can pretend to be your device.", "كل من ينزّل هذا النظام يملك المفتاح نفسه ويستطيع انتحال هوية جهازك."),
                    ("If the settings page offers it, create a new certificate or key. Otherwise ask the maker.", "إن أتاحت صفحة الإعدادات ذلك، فأنشئ شهادة أو مفتاحًا جديدًا. وإلا فاسأل الشركة المصنّعة.")),
    "left-in-login": (("Someone else's key can open this device", "مفتاح شخص آخر يستطيع فتح هذا الجهاز"),
                      ("An SSH key was left in the firmware ({what}). Its owner can log in to every device.", "تُرك مفتاح SSH داخل النظام ({what})، ويستطيع صاحبه الدخول إلى كل الأجهزة."), MAKER),
    "telnet": (("Telnet is switched on", "خدمة Telnet مفعّلة"),
               ("Telnet gives remote control without encryption. It is the main way cameras and routers get infected.", "تتيح Telnet التحكم عن بُعد بلا تشفير، وهي الطريق الرئيسي لإصابة الكاميرات وأجهزة الراوتر."), OFF),
    "open-shell": (("A command window is open to the network, with no login", "نافذة أوامر مفتوحة على الشبكة دون تسجيل دخول"),
                   ("Anyone on the network gets full control. This is a back door.", "كل من على الشبكة يحصل على تحكم كامل. هذا باب خلفي."),
                   ("Disconnect the device from the internet until the maker removes this.", "افصل الجهاز عن الإنترنت حتى تزيل الشركة المصنّعة هذا.")),
    "web-command": (("A web page on the device runs commands sent by a visitor", "صفحة على الجهاز تنفّذ أوامر يرسلها الزائر"),
                    ("Anyone who can open the page may be able to control the device.", "كل من يستطيع فتح الصفحة قد يستطيع التحكم في الجهاز."),
                    ("Disconnect the device from the internet until the maker removes this.", "افصل الجهاز عن الإنترنت حتى تزيل الشركة المصنّعة هذا.")),
    "opens-doors": (("Programs can open the router to the internet by themselves", "تستطيع البرامج فتح الراوتر للإنترنت من تلقاء نفسها"),
                    ("UPnP lets any device at home ask for this, without asking you.", "تتيح خدمة UPnP لأي جهاز في المنزل طلب ذلك دون سؤالك."), OFF),
    "cable-shell": (("A cable gives full control without a password", "كابل يمنح تحكمًا كاملًا بلا كلمة مرور"),
                    ("Someone who opens the case can connect to the board and take over.", "من يفتح الغلاف يستطيع التوصيل باللوحة والسيطرة على الجهاز."),
                    ("This only matters if strangers can touch the device.", "يهم هذا فقط إن كان الغرباء يستطيعون لمس الجهاز.")),
    "old-service": (("An old file or login service is started: {what}", "تعمل خدمة ملفات أو دخول قديمة: {what}"),
                    ("It sends passwords and files without encryption.", "ترسل كلمات المرور والملفات بلا تشفير."), OFF),
    "debug-service": (("A developer service was left on: {what}", "تُركت خدمة للمطورين مفعّلة: {what}"),
                      ("It lets anyone on the network control the device.", "تسمح لأي شخص على الشبكة بالتحكم في الجهاز."), MAKER),
    "open-to-internet": (("The settings page or a service is open to the whole internet", "صفحة الإعدادات أو إحدى الخدمات مفتوحة للإنترنت كله"),
                         ("Strangers can reach it from anywhere, not only from your home.", "يستطيع الغرباء الوصول إليها من أي مكان، لا من منزلك فقط."),
                         ("Turn off “remote management” in the settings.", "أوقف «الإدارة عن بُعد» من الإعدادات.")),
    "remote-control": (("The internet provider can change settings, over an unencrypted line", "يستطيع مزود الإنترنت تغيير الإعدادات عبر اتصال غير مشفّر"),
                       ("Someone between you and the provider could send their own settings.", "قد يرسل شخص بينك وبين المزود إعدادات من عنده."),
                       ("Ask the provider to use an https address, or turn off TR-069 if you own the router.", "اطلب من المزود استخدام عنوان https، أو أوقف TR-069 إن كان الراوتر ملكك.")),
    "unsafe-update": (("Updates can be replaced on the way", "يمكن استبدال التحديثات في الطريق"),
                      ("They are fetched without encryption or without checking who made them.", "تُجلب بلا تشفير أو دون التحقق من مصدرها."),
                      ("Download updates yourself from the maker's website and install them by hand.", "نزّل التحديثات بنفسك من موقع الشركة وثبّتها يدويًا.")),
    "default-setting": (("A built-in setting uses a password everyone knows", "إعداد مدمج يستخدم كلمة مرور يعرفها الجميع"),
                        ("{what} is “{word}” from the factory.", "قيمة {what} من المصنع هي «{word}»."), CHANGE),
    "password-in-file": (("A password is written in a file", "كلمة مرور مكتوبة في ملف"),
                         ("{what} is the same on every device of this model.", "{what} هي نفسها في كل أجهزة هذا الطراز."), CHANGE),
    "setting-password": (("A script sets a fixed password at every start", "سكربت يضع كلمة مرور ثابتة عند كل تشغيل"),
                         ("{what}. Even if you change it, it may come back.", "{what}. حتى لو غيّرتها فقد تعود."), MAKER),
    "ssh-open": (("Remote login accepts the main administrator directly", "الدخول عن بُعد يقبل المدير الرئيسي مباشرة"),
                 ("One guessed password is enough for full control.", "يكفي تخمين كلمة مرور واحدة للحصول على تحكم كامل."), OFF),
    "old-encryption": (("Still accepts encryption that is known to be weak", "ما زال يقبل تشفيرًا معروفًا بضعفه"),
                       ("Someone on the same network may be able to read or change the connection.", "قد يستطيع شخص على الشبكة نفسها قراءة الاتصال أو تغييره."), MAKER),
    "shared-pin": (("The Wi-Fi quick-connect PIN is written in the file", "رمز الاتصال السريع بالواي فاي (WPS) مكتوب في الملف"),
                   ("It is the same on every device of this model, and it opens the Wi-Fi without the password.", "هو نفسه في كل أجهزة هذا الطراز، ويفتح الواي فاي دون كلمة المرور."),
                   ("Turn off WPS in the Wi-Fi settings.", "أوقف WPS من إعدادات الواي فاي.")),
    "open-wifi": (("Can open a Wi-Fi network without a password", "قد يفتح شبكة واي فاي بلا كلمة مرور"),
                  ("Many devices do this only while you set them up.", "كثير من الأجهزة تفعل هذا أثناء الإعداد فقط."),
                  ("After setup, check that this network is gone.", "بعد الإعداد تأكد أن هذه الشبكة اختفت.")),
    "no-login": (("Something on the device can be opened without a login", "يمكن فتح خدمة على الجهاز دون تسجيل دخول"),
                 ("Anyone on the network can use it: files, video or settings.", "يستطيع أي شخص على الشبكة استخدامها: ملفات أو فيديو أو إعدادات."), OFF),
    "known-hole": (("{what} has a publicly known hole ({cve})", "في {what} ثغرة معروفة علنًا ({cve})"), ("{en}. This is judged by the version number. The maker may have fixed it without changing the number.",
                                                                                                   "{ar}. الحكم هنا من رقم الإصدار، وقد تكون الشركة أصلحتها دون تغيير الرقم."), MAKER),
    "abandoned": (("{what} is no longer maintained", "لم يعد أحد يصون {what}"), ("New holes in it will never be fixed.", "لن تُصلح الثغرات الجديدة فيه أبدًا."), MAKER),
    "old-kernel": (("The core of the system is very old: Linux {what}", "نواة النظام قديمة جدًا: لينكس {what}"),
                   ("This series stopped receiving fixes years ago.", "توقفت إصلاحات هذه السلسلة منذ سنوات."), MAKER),
}

GAPS: dict[str, Pair] = {
    "too-big": ("Too large to open", "أكبر من أن يُفتح"), "too-long": ("Code file too long to follow", "ملف كود أطول من أن يُتتبع"),
    "too-deep": ("Too many archives inside each other", "أرشيفات متداخلة أكثر من اللازم"), "damaged": ("Damaged or unusual, could not be read", "تالف أو غير معتاد، تعذرت قراءته"),
    "password": ("Locked with a password", "مقفل بكلمة مرور"), "not-parsed": ("Code we could not fully follow, checked as plain text", "كود لم نستطع تتبعه كاملًا، وفُحص كنص عادي"),
    "program": ("A ready-made program. We cannot see what it does", "برنامج جاهز لا نستطيع رؤية ما يفعله"), "no-manifest": ("The package description is missing or broken", "وصف الحزمة مفقود أو تالف"),
    "no-reader": ("A storage format we cannot open yet", "صيغة تخزين لا نستطيع فتحها بعد"), "noise": ("Compressed or encrypted data we cannot open", "بيانات مضغوطة أو مشفّرة لا نستطيع فتحها"),
    "nothing-opened": ("No files could be opened", "لم نستطع فتح أي ملف"), "cut-short": ("The image ends too early", "الصورة تنتهي قبل أوانها"),
    "budget": ("Unpacking was stopped because it grew too large", "أوقفنا فك الضغط لأن الحجم صار كبيرًا جدًا"),
    "no-lens": ("There is no lens for this kind of file yet", "لا توجد عدسة لهذا النوع من الملفات بعد"),
}

PARTS: dict[str, Pair] = {
    "trx": ("Outer wrapper (TRX)", "غلاف خارجي (TRX)"), "uimage": ("Start-up header (uImage)", "ترويسة الإقلاع (uImage)"), "files-squashfs": ("File system (SquashFS)", "نظام ملفات (SquashFS)"),
    "files-cpio": ("File system (cpio)", "نظام ملفات (cpio)"), "packed-gzip": ("Packed data (gzip)", "بيانات مضغوطة (gzip)"), "packed-xz": ("Packed data (xz)", "بيانات مضغوطة (xz)"),
    "packed-lzma": ("Packed data (lzma)", "بيانات مضغوطة (lzma)"), "packed-bzip2": ("Packed data (bzip2)", "بيانات مضغوطة (bzip2)"), "empty": ("Empty space", "مساحة فارغة"),
    "noise": ("Compressed or encrypted", "مضغوط أو مشفّر"), "other": ("Unknown data", "بيانات غير معروفة"), "ubi": ("Flash storage (UBI)", "ذاكرة فلاش (UBI)"),
    "jffs2": ("Flash storage (JFFS2)", "ذاكرة فلاش (JFFS2)"), "squashfs-old": ("Old file system", "نظام ملفات قديم"), "romfs": ("File system (romfs)", "نظام ملفات (romfs)"),
    "cramfs": ("File system (cramfs)", "نظام ملفات (cramfs)"),
}

WHEN: dict[str, Pair] = {
    "install": ("runs during installation", "يعمل أثناء التثبيت"), "startup": ("runs every time Python starts", "يعمل كلما بدأ بايثون"),
    "import": ("runs as soon as the package is loaded", "يعمل بمجرد تحميل الحزمة"), "called": ("runs only when it is used", "يعمل فقط عند استخدامه"),
}

UI: dict[str, Pair] = {
    "stop-package": ("Don't install this yet.", "لا تثبّتها الآن."), "look-package": ("Look before you install.", "ألقِ نظرة قبل التثبيت."),
    "nothing": ("Nothing found.", "لم نجد شيئًا."), "stop-firmware": ("This device needs attention.", "هذا الجهاز يحتاج انتباهك."),
    "look-firmware": ("A few things to look at.", "بعض الأمور تستحق نظرة."), "stop-file": ("Don't open this yet.", "لا تفتحه الآن."), "look-file": ("Look before you open it.", "ألقِ نظرة قبل فتحه."),
    "lead-stop": ("{n} in this file could harm you. The first one is open below.", "في هذا الملف {n} قد تضرك. أولها مفتوح في الأسفل."),
    "lead-look": ("Nothing here is clearly harmful, but {n} deserve a second look.", "لا شيء هنا ضار بوضوح، لكن {n} تستحق نظرة ثانية."),
    "lead-nothing": ("Our checks found nothing. That is not a promise: a new or clever trick can get past them.", "لم تجد فحوصنا شيئًا. هذا ليس وعدًا، فقد تتجاوزها حيلة جديدة أو ذكية."),
    "stop": ("Stop and read", "توقف واقرأ"), "look": ("Worth a look", "يستحق نظرة"), "note": ("Good to know", "للعلم"),
    "does": ("What it does", "ماذا تفعل"), "runs": ("Runs by itself", "يعمل من تلقاء نفسه"), "reads": ("Private places it mentions", "أماكن خاصة تذكرها"),
    "starts": ("Programs it can start", "برامج يمكنها تشغيلها"), "connects": ("Addresses it names", "عناوين تذكرها"), "contains": ("What is in it", "ما بداخله"),
    "none": ("Nothing seen", "لم نرَ شيئًا"), "layout": ("How the image is built", "كيف بُني النظام"), "inside": ("What is in the box", "ماذا في الصندوق"),
    "gaps": ("What we could not check", "ما لم نستطع فحصه"), "todo": ("What you can do", "ماذا تفعل أنت"), "decoded": ("What was hidden", "ما كان مخفيًا"),
    "also": ("Also in", "وأيضًا في"), "files": ("{n} files", "{n} ملف"), "more": ("and {n} more", "و{n} غيرها"), "hint": ("Each tile is a file. Lit tiles have findings.", "كل مربع ملف. المربعات المضيئة فيها ملاحظات."),
    "foot": ("PROBE read this file without running it. It works next to your antivirus and does not replace it.", "قرأ PROBE هذا الملف دون تشغيله. يعمل إلى جانب مضاد الفيروسات ولا يغني عنه."),
    "theme": ("Light or dark", "فاتح أو داكن"), "finding": ("thing", "أمر"), "findings": ("things", "أمور"), "top": ("Main", "الرئيسي"),
}


def fill(pair: Pair, values: dict[str, str]) -> Pair:
    def one(s: str) -> str:
        for k, v in values.items():
            s = s.replace("{" + k + "}", v)
        return s
    return one(pair[0]), one(pair[1])


def sentences(f: Finding) -> tuple[Pair, Pair, Pair]:
    title, why, todo = RULES[f.rule]
    return fill(title, f.values), fill(why, f.values), todo


def things(n: int) -> Pair:
    ar = "أمر واحد" if n == 1 else "أمران" if n == 2 else f"{n} أمور" if n <= 10 else f"{n} أمرًا"
    return (f"{n} thing" if n == 1 else f"{n} things"), ar


def headline(verdict: str, lens: str) -> Pair:
    if verdict == "nothing":
        return UI["nothing"]
    return UI[f"{verdict}-{'package' if lens in ('npm', 'pypi') else lens}"]


def lead(verdict: str, n: int) -> Pair:
    en, ar = things(n)
    a, b = UI[f"lead-{verdict}"]
    if n == 1 and verdict == "stop":
        return "One thing in this file could harm you. It is open below.", "في هذا الملف أمر واحد قد يضرك، وهو مفتوح في الأسفل."
    if n == 1 and verdict == "look":
        return "Nothing here is clearly harmful, but one thing deserves a second look.", "لا شيء هنا ضار بوضوح، لكن أمرًا واحدًا يستحق نظرة ثانية."
    return a.replace("{n}", en), b.replace("{n}", ar)
