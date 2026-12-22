<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/about/logo-dark.svg">
    <img src="docs/about/logo.svg" height="84" alt="Qassas">
  </picture>
</p>
<!-- /logo -->

# Qassas (قصاص)

Qassas is a course in digital forensics and incident response for Kuwait and the Gulf, in Arabic and English, with
labs that run in the browser, a practice case and a toolkit in Python. It is named after the *qassas al-athar*, the
trackers of Kuwait and Arabia who read a single footprint and knew who had passed, how fast and how long ago.

The site is https://qassas.3li.info/ and the Arabic part of this page is [below](#العربية).

![The front page of Qassas](docs/about/shot-en.webp)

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
| `qassas custody add\|show\|verify LOG` | A hash chained chain of custody log that names the exact entry someone edited |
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

Fourteen read only tools: identify, hash, metadata, strings, browser history, shortcuts, logs, pcap, custody,
manifest, full case examination, glossary, law and lessons. Every path is confined to `--root`.

```json
{
  "mcpServers": {
    "qassas": { "command": "qassas", "args": ["mcp", "--root", "/path/to/qassas-case-01"] }
  }
}
```

## The course

| | Module | | Module |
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
qassas/            the toolkit, with its data: lessons, glossary, law, tools, signatures, the case
site/              site text and lab definitions
docs/              the website served by GitHub Pages
scripts/           build_site.py, check_lang.py, preflight.py
tools/explainer/   script, frames, narration and the builder for the explainer video
tests/, test/      Python tests, browser parity tests and the browser test suite
```

The project's rules are written as tests: every text exists in both languages, every number in English is in the Arabic
too, an Arabic period only closes a sentence, there are no long dashes, built files match their sources byte for byte,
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

قصاص دورة في التحقيق الرقمي والاستجابة للحوادث، مكتوبة للكويت والخليج العربي بالعربية والإنجليزية، ومعها مختبرات تعمل في المتصفح وقضية تدريبية ومجموعة أدوات بلغة Python.

واسمه من قصاصي الأثر في الكويت والجزيرة العربية، الذين كانوا يقرؤون أثر القدم الواحدة فيعرفون من مر وبأي سرعة ومنذ متى.

![الصفحة الأولى في موقع قصاص](docs/about/shot-ar.webp)

- **خمس عشرة وحدة** في نحو 38 ساعة، من المبادئ الأولى إلى تقرير الخبير، وفي كل وحدة درس وخطوات وأخطاء شائعة وملاحظة عن القانون الكويتي واختبار قصير
- **قضية تدريبية** على أدلة مصطنعة، فيها رسالة تصيد ومناقصة مسربة وصباح كامل من السجلات والاختصارات وسجل التصفح وحركة الشبكة، ومعها اثنا عشر سؤالا تصحح إجاباتها بالبصمات
- **ستة مختبرات في المتصفح** للبصمات وتواقيع الملفات وبيانات الصور مع أقرب منطقة كويتية، وفيها سجل حيازة تستطيع كسره والخط الزمني للقضية والتحقق من إجاباتها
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
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Qassas is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Each law and reporting deadline in the Qassas register carries its source, so when one changes in a Gulf state the book is corrected from the new text. It adds:

- A register of 35 laws, rulings and standards on digital evidence and breach reporting, each with its source (chapter 4, Laws, Regulations, and Standards)
- A hash-chained custody log the reader can break, to see how an edit gives itself away (chapter 7, Cryptography and Trust Infrastructure)
- A full case on synthetic evidence for the reader to solve step by step, from the phishing email to the report (chapter 19, Security Operations, Threat Intelligence and Incident Response)

The [About page](https://qassas.3li.info/about/en/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

قصاص دورة في التحقيق الرقمي للطلاب والمحللين الجدد وفرق التقنية في الكويت والخليج العربي، فيها مختبرات وقضية تدريبية ومجموعة أدوات.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

لكل قانون ومهلة إبلاغ في سجل قصاص مصدره، فإذا تغير شيء منها في دولة خليجية عدلت فقرات الكتاب على النص الجديد.

- سجل فيه 35 قانونا وحكما ومعيارا عن الدليل الرقمي والإبلاغ عن الاختراق، ولكل منها مصدره (الفصل 4، الحوكمة والسياسات والأطر والامتثال)
- سجل حيازة مسلسل بالبصمات يكسره القارئ بنفسه ليرى كيف ينكشف التعديل (الفصل 5، التشفير)
- قضية كاملة على أدلة مصطنعة يحلها القارئ خطوة خطوة، من رسالة التصيد إلى التقرير (الفصل 15، الاستجابة للحوادث والتحقيق الرقمي)

في [صفحة عن الأداة](https://qassas.3li.info/about/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## Licence

The code is under the [MIT licence](LICENSE). The lessons, images and narration are under CC BY 4.0, so they can be
used in class with credit. See [NOTICE.md](NOTICE.md).
