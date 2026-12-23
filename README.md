# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> Qassas | قصاص

<!-- film -->
![Ten seconds of Qassas: a question of the case asks where a deleted photo was taken, the lab reads the place from inside it, and the answer is marked correct](docs/about/flow-en.gif)

Learn digital forensics on a complete case.

**[Open it](https://qassas.3li.info/)** | [How it works](https://qassas.3li.info/about/en/) | [بالعربية](#العربية)
<!-- /film -->

Qassas is a course in digital forensics and incident response for Kuwait and the Gulf, in Arabic and English, with
labs that run in the browser, a practice case and a toolkit in Python. It is named after the *qassas al-athar*, the
trackers of Kuwait and Arabia who read a single footprint and knew who had passed, how fast and how long ago.

- **15 modules**, about 38 hours, from first principles to the expert report. Each has a lesson, steps, common
  mistakes, a note on Kuwaiti law and a quiz.
- **A practice case** built from synthetic evidence: a phishing email, a leaked tender and a morning of logs,
  shortcuts, browser history and network traffic to reconstruct, with twelve questions graded by hash.
- **Six labs in the browser**: fingerprints, file signatures, photo metadata with the nearest Kuwaiti area, a custody
  log you can break, the case timeline and the case check.
- **A toolkit** in Python with no dependencies that does what the site teaches, and an **MCP server** through which AI
  assistants can use the same tools, read only.
- **A legal register** of 35 laws, rulings and standards across Kuwait, the GCC and international bodies, each linked
  to its source.
- **An explainer video** in Arabic and English, with captions.

## Quick start

```sh
pipx install git+https://github.com/SiteQ8/Qassas      # Python 3.9 or newer, nothing else
qassas lab make --out qassas-case-01                    # write the practice case
qassas manifest verify qassas-case-01/manifest.json --root qassas-case-01/evidence
qassas report qassas-case-01 --lang ar --out report-ar.md
```

It also runs from a clone without installing: `python3 -m qassas --help`.

## The toolkit

| Command | What it does |
|---|---|
| `qassas hash FILE...` | MD5, SHA-1 and SHA-256 in one pass |
| `qassas manifest create\|verify` | Hash every evidence file and check nothing changed, also as `sha256sum -c` |
| `qassas custody add\|show\|verify LOG` | A hash-chained custody log that names the exact entry someone edited |
| `qassas identify PATH` | Identify files by content and flag names that lie about their type |
| `qassas carve IMAGE [OUT]` | Carve JPEG, PNG, GIF, PDF and ZIP from raw data, walking JPEG markers so thumbnails do not cut photos |
| `qassas meta FILE...` | EXIF with GPS and the nearest Kuwaiti area, PNG text, PDF info and revisions, Office properties |
| `qassas strings FILE` | ASCII, UTF-8 and UTF-16 strings that find Arabic, plus URLs, emails, IPv4, Kuwaiti mobiles and IBANs |
| `qassas browser HISTORY` | Chromium and Firefox visits, downloads and searches, read from a copy |
| `qassas lnk FILE...` | Windows shortcut target, times and volume |
| `qassas logs FILE` | Linux auth.log or exported Windows events, with guessing, guess then success, cleared logs and risky sudo |
| `qassas pcap FILE` | DNS, TLS server names, HTTP, conversations and beaconing |
| `qassas timeline CASE` | Every source merged in UTC and shown in Kuwait time |
| `qassas report CASE --lang ar\|en` | A full examination report with the source of every finding |
| `qassas lab make\|check` | Write the practice case or grade your answers |
| `qassas glossary`, `qassas law` | Terms and laws in both languages |
| `qassas mcp --root DIR` | The MCP server |

### MCP server

Fourteen read-only tools: identify, hash, metadata, strings, browser history, shortcuts, logs, pcap, custody,
manifest, full case examination, glossary, law and lessons. Every path is confined to `--root`.

```json
{
  "mcpServers": {
    "qassas": { "command": "qassas", "args": ["mcp", "--root", "/path/to/qassas-case-01"] }
  }
}
```

## The course

| No. | Module | No. | Module |
|---|---|---|---|
| 1 | Reading the trace | 9 | Logs and logins |
| 2 | The law in Kuwait and the Gulf | 10 | Memory forensics |
| 3 | At the scene | 11 | Network forensics |
| 4 | Imaging and hashing | 12 | Browsers and phishing |
| 5 | Chain of custody | 13 | Mobile devices |
| 6 | Files, signatures and carving | 14 | Building the timeline |
| 7 | Metadata: where and when | 15 | The report and the case |
| 8 | Windows artifacts | | |

## How it is built

```
qassas/            the toolkit and its data: lessons, glossary, law, tools, signatures, case
site/              site text and lab definitions
docs/              the website served by GitHub Pages
scripts/           build_site.py, check_lang.py, preflight.py
tools/explainer/   script, narration, and what draws the frames and builds the explainer video
tests/, test/      Python tests, browser parity tests and the browser test suite
```

The project's rules are written as tests: every text exists in both languages, every number in English is in the Arabic
too, an Arabic full stop only closes a sentence, built files match their sources byte for byte,
the practice case comes out the same every time, the browser and Python give the same hashes and answers, and every
page opens in both languages on a phone and a desk without errors.

```sh
python3 scripts/preflight.py
```

## Limits

- Every piece of evidence is synthetic. People, companies and domains are invented, domains end in `.example` and
  addresses come from the documentation ranges.
- The legal register is teaching material, not legal advice. Check the official gazette before relying on a provision.
- The centres of the Kuwaiti areas are approximate, so confirm a location on a proper map before reporting it.

<div dir="rtl">

## العربية

<!-- film-ar -->
![عشر ثوان من قصاص، سؤال من القضية عن مكان صورة محذوفة، يقرأ المختبر موقعها من داخلها ثم تظهر الإجابة صحيحة](docs/about/flow.gif)

تعلم التحقيق الرقمي على قضية كاملة، خطوة خطوة.

**[افتحها](https://qassas.3li.info/)** | [شرحها](https://qassas.3li.info/about/)
<!-- /film-ar -->

قصاص دورة في التحقيق الرقمي والاستجابة للحوادث، مكتوبة للكويت والخليج العربي بالعربية والإنجليزية، ومعها مختبرات تعمل في المتصفح وقضية تدريبية ومجموعة أدوات بلغة Python.

واسمه من قصاصي الأثر في الكويت والجزيرة العربية، الذين كانوا يقرؤون أثر القدم الواحدة فيعرفون من مر وبأي سرعة ومنذ متى.

- **خمس عشرة وحدة** في نحو 38 ساعة، من المبادئ الأولى إلى تقرير الخبير، وفي كل وحدة درس وخطوات وأخطاء شائعة وملاحظة عن القانون الكويتي واختبار قصير
- **قضية تدريبية** على أدلة مصطنعة، فيها رسالة تصيد ومناقصة مسربة وصباح كامل من السجلات والاختصارات وسجل التصفح وحركة الشبكة، ومعها اثنا عشر سؤالا تصحح إجاباتها بالبصمات
- **ستة مختبرات في المتصفح** للبصمات وتواقيع الملفات وبيانات الصور مع أقرب منطقة كويتية، وفيها سجل حيازة تعبث به فترى كيف ينكشف العبث، والخط الزمني للقضية والتحقق من إجاباتها
- **مجموعة أدوات** بلغة Python لا تحتاج إلى حزم أخرى وتنفذ ما يعلمه الموقع، ومعها **خادم MCP** تستخدم به المساعدات الذكية الأدوات نفسها للقراءة فقط
- **سجل قانوني** فيه 35 قانونا وحكما ومعيارا في الكويت ودول الخليج العربي والهيئات الدولية، ولكل منها رابط إلى مصدره
- **فيديو تعريفي** بالعربية والإنجليزية مع ترجمة نصية

### التشغيل

</div>

```sh
pipx install git+https://github.com/SiteQ8/Qassas
qassas lab make --out qassas-case-01
qassas report qassas-case-01 --lang ar --out report-ar.md
```

<div dir="rtl">

كل الأدلة مصطنعة، فالأشخاص والشركات والنطاقات مختلقة، والنطاقات كلها على الامتداد <code dir="ltr">.example</code> وعناوين IP من المجموعات المخصصة للتوثيق.

والسجل القانوني مادة تعليمية وليس استشارة قانونية، فراجع الجريدة الرسمية قبل الاعتماد على أي نص.

</div>

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 19 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), asks for a chain of custody from the first hour, because the decision to prosecute comes later. Qassas puts that log in your hands and lets you try to change a line.

Qassas is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## في كتابي

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في فصل الاستجابة للحوادث والتحقيق الرقمي من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) أن سلسلة الحيازة تسجل كل من لمس الدليل ومتى ولماذا، وفي قصاص تمسك هذا السجل بيدك وتحاول أن تغير فيه سطرا.

قصاص من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

The code is under the [MIT licence](LICENSE). The lessons, images and narration are under CC BY 4.0, so they can be
used in class with credit. See [NOTICE.md](NOTICE.md).
