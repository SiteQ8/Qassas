// Draw the pictures of the explainer, 1920 by 1080, and the moving picture of the timeline.
// The bytes, the digests, the custody log and the times are read from the practice case or computed here,
// so a change in the case reaches the film without a correction by hand.
//
// Run:  node tools/explainer/frames.mjs      then:  python3 tools/explainer/build.py
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const at = (path) => fileURLToPath(new URL(path, import.meta.url));
const docs = 'file://' + at('../../docs/');
const esc = (s) => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;');
const range = (n) => [...Array(n).keys()];

const face = (name, file, weight) =>
  `@font-face{font-family:"${name}";font-weight:${weight};src:url("${docs}fonts/${file}")}`;
const CSS = [400, 600].map((w) =>
  face('Instrument Sans', `instrument-sans-latin-${w}-normal.woff2`, w) +
  face('Noto Kufi Arabic', `noto-kufi-arabic-arabic-${w}-normal.woff2`, w)).join('') +
  face('JetBrains Mono', 'jetbrains-mono-latin-400-normal.woff2', 400) + `
*{box-sizing:border-box;margin:0}
body{width:1920px;height:1080px;background:#eae9e5;color:#1b1b19;font:400 27px/1.65 "Instrument Sans","Noto Kufi Arabic",sans-serif;overflow:hidden;position:relative}
svg{position:absolute;inset:0;width:1920px;height:1080px}
text{font-family:"Instrument Sans","Noto Kufi Arabic",sans-serif;font-size:34px;fill:#1b1b19}
.m,.big{font-family:"JetBrains Mono",monospace}
.big{font-size:42px}
.s{fill:#504f4a;font-size:29px}
.h{font-weight:600}
.l{stroke:#1b1b19;stroke-width:2.5;fill:none}
.t{stroke:#87847b;stroke-width:1.5;fill:none}
.w{fill:#fff;stroke:#1b1b19;stroke-width:2.5}
.k{fill:#1b1b19}
.b{fill:#80580d}.a{fill:#1d5aa0}.r{fill:#a8241b}
.kb{stroke:#80580d}.kr{stroke:#a8241b}
.on{fill:#f1f0ec}.off{fill:#bdbbb3;font-size:29px}
.sheet{position:absolute;top:130px;width:800px;height:760px;padding:56px 60px;background:#fff;border:2px solid #cccac2}
.sheet h1{font-size:46px;line-height:1.4;font-weight:600}
.sheet h1+p{margin-top:10px}
.sheet h2{font-size:32px;font-weight:600;margin:34px 0 14px;padding-bottom:8px;border-bottom:2px solid #1b1b19}
.sheet bdi{font-size:24px}
.sheet .row{display:flex;justify-content:space-between;border-bottom:1.5px solid #cccac2;padding:9px 0}
.sheet h2+.row{margin-top:-14px}`;
const page = (body) => `<!doctype html><meta charset="utf-8"><style>${CSS}</style><body>${body}</body>`;
const svg = (body) => page(`<svg viewBox="0 0 1920 1080">${body}</svg>`);
const T = (x, y, s, cls = '', anchor = 'start') =>
  `<text x="${x}" y="${y}" class="${cls}" text-anchor="${anchor}">${s}</text>`;
const mid = (x, y, s, cls = '') => T(x, y, s, cls, 'middle');
const AR = (x, y, s, cls = '', anchor = 'middle') =>
  `<text x="${x}" y="${y}" class="${cls}" text-anchor="${anchor}" direction="rtl">${s}</text>`;
const rule = (y) => `<path class="t" d="M130 ${y}H1790"/>`;

// 1. Three acts, and the line that each of them left.
const ACTS = [
  ['فتح ملف', 'file opened', 'prices.xlsx', '2026-09-14 10:21:07', 'Recent/prices.lnk'],
  ['إرسال رسالة', 'message sent', 'supplier.example', '2026-09-14 10:24:51', 'mail.log'],
  ['قبول دخول', 'login accepted', '203.0.113.9', '2026-09-15 03:00:12', 'auth.log'],
];
const traces = (step) => svg(ACTS.map(([arabic, english, what, when, file], i) => {
  const y = 310 + i * 164, late = i === 2 && step > 1;
  return rule(y - 82) + AR(170, y - 12, arabic, 'h', 'end') + T(170, y + 38, english, 's') + T(520, y + 12, what, 'm') +
    (step > 1 ? T(960, y + 12, when, late ? 'm b' : 'm') + T(1430, y + 12, file, 'm s') : '') +
    (late ? `<path class="kb" d="M130 ${y - 82}v164" stroke-width="8"/>` : '');
}).join('') + rule(720));

// 2. A line of prints, and what is measured in it: five prints whose steps grow longer.
const SOLE = 'M-3-43C10-44 18-35 18-21C18-9 12 0 11 10C10 20 13 26 12 33C10 42-8 43-11 34C-13 26-12 16-14 4C-17-8-20-19-17-30C-15-38-10-42-3-43Z';
const STEPS = [71, 74, 88, 104], CM = 4.55, SIZE = 1.62;
const prints = STEPS.reduce((xs, cm) => [...xs, xs.at(-1) + cm * CM], [176]);
const tracker = (step) => svg(
  '<path class="t" d="M90 520H1830" stroke-dasharray="26 10 4 10"/>' +
  prints.map((x, i) => {
    const y = 520 + (i % 2 ? 78 : -78);
    return `<g transform="translate(${x} ${y}) rotate(${i % 2 ? 97 : 83}) scale(${i % 2 ? -SIZE : SIZE} ${SIZE})">
      <path d="${SOLE}" fill="#fff" stroke="#1b1b19" stroke-width="1.7"/><path d="M-12 8H11" stroke="#1b1b19" stroke-width="1.1"/></g>` +
      (step > 1 ? `<path class="t" d="M${x} ${y + (i % 2 ? 60 : -60)}V760"/>` : '');
  }).join('') +
  (step < 2 ? '' : STEPS.map((cm, i) => {
    const [a, b] = [prints[i], prints[i + 1]];
    return `<path class="l" d="M${a} 740H${b}M${a} 726v28M${b} 726v28"/>` + mid((a + b) / 2, 806, `${cm} cm`, 'm');
  }).join('') +
  `<path class="l" d="M${prints[0] - 43 * SIZE} 330h${86 * SIZE}m0-14v28M${prints[0] - 43 * SIZE} 316v28"/>` + mid(prints[0], 292, '31 cm', 'm') +
  `<path d="M1240 250h${50 * CM}v16h-${50 * CM}z" fill="#fff" stroke="#1b1b19" stroke-width="2"/><path class="k" d="M1240 250h${25 * CM}v16h-${25 * CM}z"/>` +
  [0, 25, 50].map((cm) => mid(1240 + cm * CM, 232, cm === 50 ? '50 cm' : cm, 'm s')).join('')));

// 3. The original, the write blocker and the copy, with the first bytes of a document of the case.
const BYTES = readFileSync(at('../../docs/labs/case-01/evidence/Documents/Tender_2026_Final.pdf')).subarray(0, 24);
const hex = (bytes) => [...bytes].map((v) => v.toString(16).padStart(2, '0').toUpperCase());
const disk = (x, arabic, name, cls) => `<path class="w" d="M${x} 300h480v360h-480z"/>` +
  AR(x + 240, 372, arabic, 'h') + mid(x + 240, 420, name, cls) +
  [0, 8, 16].map((from, i) => mid(x + 240, 510 + i * 48, hex(BYTES.subarray(from, from + 8)).join(' '), 'm s')).join('');
const imaging = (step) => svg(disk(110, 'القرص الأصلي', 'original disk', 's') +
  (step < 2 ? '' :
    '<path class="k" d="M820 300h280v360h-280z"/>' + AR(960, 460, 'مانع الكتابة', 'h on') + mid(960, 512, 'write blocker', 'off') +
    '<path class="l" d="M590 400H806"/><path class="k" d="M806 388l16 12-16 12z"/>' + mid(700, 380, 'read', 's') + AR(700, 446, 'قراءة', 's') +
    '<path class="kr" d="M1330 580H1130" stroke-width="3" stroke-dasharray="14 9"/><path class="kr" d="M1116 548v64" stroke-width="8"/>' +
    mid(1216, 562, 'write', 's') + AR(1216, 628, 'كتابة', 's')) +
  (step < 3 ? '' : disk(1330, 'النسخة', 'laptop.img', 'm s') + '<path class="l" d="M1100 400H1316"/><path class="k" d="M1316 388l16 12-16 12z"/>'));

// 4. One bit of the copy is turned. Both digests are worked out here.
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const copy = Buffer.from(BYTES.subarray(0, 16)), turned = Buffer.from(copy);
turned[5] ^= 1;
const row = (marks, before, pitch, y) => marks.map((s, i) =>
  T(520 + i * pitch, y, s, before && before[i] !== s ? 'big b' : 'big')).join('');
const block = (y, bytes, before, arabic, english) => {
  const [d, was] = [sha(bytes), before && sha(before)], at = bytes.findIndex((v, i) => before && v !== before[i]);
  return rule(y - 74) + AR(130, y, arabic, 'h', 'end') + T(130, y + 44, english, 's') + T(130, y + 92, 'SHA-256', 'm s') +
    row(hex(bytes), before && hex(before), 76, y) + (at < 0 ? '' : `<path class="kb" d="M${514 + at * 76} ${y + 14}h62" stroke-width="5"/>`) +
    [0, 1].map((half) => row([...d.slice(half * 32, half * 32 + 32)], was && [...was.slice(half * 32, half * 32 + 32)], 38, y + 92 + half * 58)).join('');
};
const hash = (step) => svg(block(310, copy, null, 'النسخة', 'the copy') + rule(526) +
  (step < 2 ? '' : block(600, turned, copy, 'تغير بت واحد', 'one bit turned') + rule(816)));

// 5. The custody log of the case: every entry carries the hash of the entry before it.
const kuwait = (iso) => new Date(Date.parse(iso) + 3 * 36e5);
const LOG = readFileSync(at('../../docs/labs/case-01/custody/custody.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).slice(0, 5);
const custody = (step) => svg((step < 2 ? '' : T(1130, 158, 'prev', 's') + T(1590, 158, 'hash', 's')) + rule(188) + LOG.map((entry, i) => {
  const y = 262 + i * 126;
  return T(130, y, entry.seq, 'm') + T(200, y, kuwait(entry.time_utc).toISOString().slice(11, 16), 'm') + T(350, y, entry.action, 'h') + T(610, y, esc(entry.by)) +
    (step < 2 ? '' : T(1130, y, entry.prev.slice(0, 8), 'm s') + T(1590, y, entry.hash.slice(0, 8), 'm b') + (i === LOG.length - 1 ? '' :
      `<path class="kb" d="M1572 ${y - 6}L1300 ${y + 116}" stroke-width="2.5"/><path class="b" d="M1286 ${y + 122}l12-17 9 20z"/>`)) + rule(y + 52);
}).join(''));

// 6. Every file of the case on one scale of time, from 08:40 to 10:08 in Kuwait.
const LANES = ['Browser/History', 'Recent/Tender_Update.lnk', 'LAPTOP-FHD01_security.jsonl', 'capture.pcap', 'srv-files_auth.log', 'custody.jsonl'];
const [FROM, TO] = [520, 608], X = (minute) => 640 + (minute - FROM) / 90 * 1130;
const MARKS = JSON.parse(readFileSync(at('../../docs/data/bundle.json'), 'utf8')).timeline.flatMap((e) => {
  const lane = LANES.findIndex((file) => e.artifact?.endsWith(file)), t = kuwait(e.time_utc);
  const minute = t.getUTCHours() * 60 + t.getUTCMinutes() + t.getUTCSeconds() / 60;
  if (lane < 0 || t.toISOString().slice(0, 10) !== '2026-10-04' || minute < FROM || minute > TO) return [];
  if (['dns_query', 'session_opened'].includes(e.type) || (e.source === 'network' && !e.description.includes('updates.'))) return [];
  const leak = e.type === 'http' || (e.type === 'ssh_accepted' && e.description.includes('203.0.113.'));
  return [{ minute, lane, width: e.type === 'ssh_failed' ? 2.4 : 7, cls: leak ? 'r' : e.source === 'network' ? 'a' : 'k' }];
});
const clock = (m) => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
const timeline = (now) => svg(LANES.map((file, i) => rule(250 + i * 108) + T(130, 230 + i * 108, file, 'm s')).join('') +
  [520, 540, 560, 580, 600].map((m) => `<path class="t" d="M${X(m)} 168V812" stroke-dasharray="3 7"/>` + mid(X(m), 866, clock(m), 'm s')).join('') +
  MARKS.filter((k) => k.minute <= now).map((k) => `<path class="${k.cls}" d="M${(X(k.minute) - k.width / 2).toFixed(1)} ${222 + k.lane * 108}h${k.width}v56h-${k.width}z"/>`).join('') +
  (now > FROM && now < TO ? `<path class="l" d="M${X(now).toFixed(1)} 168V812"/>` : ''));

// 7. The report that the tool writes, in both languages.
const REPORT = {
  en: ['ltr', 'Examination report', 'Every finding below cites the file it came from.', 'Integrity', 'Every file matches the acquisition manifest.', 'chain intact', 'Files by content'],
  ar: ['rtl', 'تقرير الفحص', 'كل نتيجة فيه تذكر الملف الذي جاءت منه.', 'سلامة الأدلة', 'كل الملفات تطابق سجل البصمات المكتوب لحظة الحصول عليها.', 'السلسلة سليمة', 'الملفات بحسب محتواها'],
};
const FOUND = [['Browser/History', 'sqlite'], ['Network/capture.pcap', 'pcap_le'], ['Recent/Tender_Update.lnk', 'lnk']];
const code = (s) => `<bdi class="m" dir="ltr">${s}</bdi>`;
const sheet = (lang, x) => {
  const [dir, title, about, integrity, files, chain, content] = REPORT[lang];
  return `<div class="sheet" dir="${dir}" lang="${lang}" style="left:${x}px"><h1>${title}</h1><p>${about}</p><h2>${integrity}</h2><p>${files}</p>
    <p>${code('custody.jsonl')} ${chain}</p><h2>${content}</h2>${FOUND.map((f) => `<p class="row">${f.map(code).join('')}</p>`).join('')}</div>`;
};
const report = page(sheet('en', 130) + sheet('ar', 990));

const FRAMES = {
  '01-traces-1': traces(1), '01-traces': traces(2),
  '02-tracker-1': tracker(1), '02-tracker': tracker(2),
  '03-imaging-1': imaging(1), '03-imaging-2': imaging(2), '03-imaging': imaging(3),
  '04-hash-1': hash(1), '04-hash': hash(2),
  '05-custody-1': custody(1), '05-custody': custody(2),
  '06-timeline': timeline(TO), '07-report': report,
};
const browser = await chromium.launch({ args: ['--no-sandbox', '--allow-file-access-from-files'] });
const tab = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
await tab.goto('file://' + at('./frames.mjs'));   // a page of its own, so that the faces load from the folder
const draw = async (html, path) => {
  await tab.setContent(html);
  await tab.evaluate(() => document.fonts.ready);
  await tab.screenshot({ path });
};
const only = process.argv.slice(2);
for (const [name, html] of Object.entries(FRAMES)) if (!only.length || only.some((s) => name.startsWith(s))) await draw(html, at(`./frames/${name}.png`));

// The marks of the timeline arrive in the order of the morning: a pause, six seconds of marks and a pause.
if (!only.length || only.includes('clip')) {
  const dir = mkdtempSync(join(tmpdir(), 'qassas-')), [wait, run] = [36, 150];
  for (const i of range(wait + run + 1)) await draw(timeline(FROM + Math.max(0, i - wait) / run * (TO - FROM)), join(dir, `${String(i).padStart(3, '0')}.png`));
  execFileSync('ffmpeg', ['-y', '-loglevel', 'error', '-framerate', '24', '-i', join(dir, '%03d.png'),
    '-vf', 'scale=out_color_matrix=bt709:out_range=tv:flags=lanczos+accurate_rnd+full_chroma_int,format=yuv420p',
    '-colorspace', 'bt709', '-color_primaries', 'bt709', '-color_trc', 'bt709', '-color_range', 'tv',
    '-c:v', 'libx264', '-crf', '12', '-preset', 'medium', at('./frames/06-timeline.mp4')]);
  rmSync(dir, { recursive: true });
}
await browser.close();
console.log('frames drawn');
