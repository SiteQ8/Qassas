#!/usr/bin/env python3
"""Build the Qassas explainer videos and their captions from versioned sources.

Inputs (all in this folder):
  script.json      the authored narration, split into scenes and caption cues
  words.json       the time of each word in the narration, used only for timing
  narration/*.mp3  the narration takes (Arabic and English)
  frames/*         the pictures that frames.mjs draws: one for each cue of a
                   scene, or one moving picture for the whole scene

Outputs (in docs/media/explainer):
  qassas-explainer-ar.mp4 / -en.mp4   1920x1080 H.264 with AAC narration
  qassas-explainer-ar.vtt / -en.vtt   captions taken from the authored text
  poster.jpg                          the timeline, for the video element

Caption wording always comes from script.json. words.json only says when each
cue starts: every start is anchored to the word that best matches the cue's
first word near its expected position, so a scene never changes before its
sentence is spoken.

Usage: python3 tools/explainer/build.py [--check | --captions]
--check verifies that the committed captions match what the sources produce.
--captions writes the captions and leaves the videos as they are.
"""
import difflib
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT = os.path.join(ROOT, "docs", "media", "explainer")
W, H, FPS = 1920, 1080, 24
XFADE = 0.4
TAIL = 1.6  # seconds the last scene holds after the narration ends
LEAD = 0.18  # a cut lands this long before the first word of its sentence
GROUND = "0xeae9e5"  # the ground of the pictures: the film opens from it and closes into it
# The pictures are RGB, the film is BT.709: convert with exact rounding, or white comes out tinted.
EXACT = "flags=lanczos+accurate_rnd+full_chroma_int+full_chroma_inp"
BT709 = ["-colorspace", "bt709", "-color_primaries", "bt709", "-color_trc", "bt709", "-color_range", "tv"]

DIACRITICS = re.compile(r"[ً-ْٰـ]")


def norm(word):
    word = DIACRITICS.sub("", word.lower())
    word = re.sub(r"[^\w؀-ۿ]", "", word)
    return word.replace("أ", "ا").replace("إ", "ا").replace("آ", "ا").replace("ة", "ه").replace("ى", "ي")


def duration(path):
    out = subprocess.check_output(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", path])
    return float(out.decode().strip())


def anchor_times(cues, words):
    """Return the start time of every cue, in order."""
    authored = []
    starts = []
    for cue in cues:
        starts.append(len(authored))
        authored.extend(cue.split())
    total_a, total_w = len(authored), len(words)
    times, floor = [], 0
    for k, a_idx in enumerate(starts):
        if k == 0:
            times.append(0.0)
            continue
        expect = round(a_idx * total_w / total_a)
        target = norm(authored[a_idx])
        target2 = norm(authored[a_idx + 1]) if a_idx + 1 < total_a else ""
        best, best_score = None, -1.0
        for j in range(max(floor, expect - 8), min(total_w, expect + 9)):
            s1 = difflib.SequenceMatcher(None, target, norm(words[j][0])).ratio()
            s2 = difflib.SequenceMatcher(None, target2, norm(words[j + 1][0])).ratio() if target2 and j + 1 < total_w else 0
            score = s1 + 0.6 * s2 - 0.02 * abs(j - expect)
            if score > best_score:
                best, best_score = j, score
        floor = best + 1
        times.append(max(0.0, words[best][1] - LEAD))
    return times


def vtt_time(t):
    h, rem = divmod(t, 3600)
    m, s = divmod(rem, 60)
    return "%02d:%02d:%06.3f" % (h, m, s)


def build_captions(lang, script, words, audio_len):
    cues, scene_of_cue = [], []
    for i, scene in enumerate(script["scenes"]):
        for cue in scene[lang]:
            cues.append(cue)
            scene_of_cue.append(i)
    times = anchor_times(cues, words)
    lines = ["WEBVTT", "Kind: captions", "Language: " + lang, ""]
    for k, cue in enumerate(cues):
        start = times[k]
        end = times[k + 1] - 0.05 if k + 1 < len(cues) else audio_len
        lines += [str(k + 1), vtt_time(start) + " --> " + vtt_time(end), cue, ""]
    shots = []  # what is on the screen, and from when: a new picture comes with its own cue
    for k, i in enumerate(scene_of_cue):
        scene, nth = script["scenes"][i], k - scene_of_cue.index(i)
        name = scene.get("clip") or scene["frames"][nth] + ".png"
        if not shots or shots[-1][0] != name:
            shots.append((name, times[k]))
    return "\n".join(lines), shots


def render(lang, shots, audio, audio_len, out_path, tmp):
    total = audio_len + TAIL
    bounds = [start for _, start in shots] + [total]
    segs = []
    for i, (name, _) in enumerate(shots):
        dur = bounds[i + 1] - bounds[i] + (XFADE if i + 1 < len(shots) else 0)
        seg = os.path.join(tmp, "%s-%02d.mp4" % (lang, i))
        source = os.path.join(HERE, "frames", name)
        cmd = ["ffmpeg", "-y", "-loglevel", "error"]
        if name.endswith(".mp4"):
            hold = max(0.0, dur - duration(source))
            cmd += ["-i", source, "-vf", "fps=%d,setsar=1,tpad=stop_mode=clone:stop_duration=%.3f" % (FPS, hold), "-t", "%.3f" % dur]
        else:
            cmd += ["-loop", "1", "-framerate", str(FPS), "-i", source, "-frames:v", str(int(round(dur * FPS))),
                    "-vf", "scale=%d:%d:out_color_matrix=bt709:out_range=tv:%s,format=yuv420p,setsar=1" % (W, H, EXACT)]
        cmd += ["-an", "-c:v", "libx264", "-preset", "veryfast", "-crf", "10", *BT709, seg]
        subprocess.check_call(cmd)
        segs.append((seg, dur))

    inputs, filt, last, offset = [], [], "0:v", 0.0
    for seg, _ in segs:
        inputs += ["-i", seg]
    for i in range(1, len(segs)):
        offset += segs[i - 1][1] - XFADE
        label = "v%d" % i
        filt.append("[%s][%d:v]xfade=transition=fade:duration=%.2f:offset=%.3f[%s]" % (last, i, XFADE, offset, label))
        last = label
    filt.append("[%s]fade=t=in:st=0:d=0.5:color=%s,fade=t=out:st=%.3f:d=0.8:color=%s,format=yuv420p[vout]" % (last, GROUND, total - 0.8, GROUND))
    n = len(segs)
    filt.append("[%d:a]loudnorm=I=-16:TP=-1.5:LRA=11,apad=whole_dur=%.3f[aout]" % (n, total))
    cmd = (["ffmpeg", "-y", "-loglevel", "error"] + inputs + ["-i", audio, "-filter_complex", ";".join(filt),
           "-map", "[vout]", "-map", "[aout]", "-c:v", "libx264", "-preset", "slow", "-crf", "23",
           "-profile:v", "high", "-pix_fmt", "yuv420p", *BT709, "-c:a", "aac", "-b:a", "128k", "-ar", "48000",
           "-movflags", "+faststart", "-t", "%.3f" % total, out_path])
    subprocess.check_call(cmd)


def main():
    check = "--check" in sys.argv
    captions = "--captions" in sys.argv
    script = json.load(open(os.path.join(HERE, "script.json"), encoding="utf-8"))
    words = json.load(open(os.path.join(HERE, "words.json"), encoding="utf-8"))
    os.makedirs(OUT, exist_ok=True)
    problems = []
    for lang, take in (("ar", "ar-2"), ("en", "en-2")):
        audio = os.path.join(HERE, "narration", lang + ".mp3")
        audio_len = duration(audio)
        vtt, shots = build_captions(lang, script, words[take], audio_len)
        vtt_path = os.path.join(OUT, "qassas-explainer-%s.vtt" % lang)
        if check:
            current = open(vtt_path, encoding="utf-8").read() if os.path.exists(vtt_path) else ""
            if current != vtt:
                problems.append(vtt_path + " is stale")
            continue
        with open(vtt_path, "w", encoding="utf-8") as fh:
            fh.write(vtt)
        if captions:
            continue
        print(lang, "pictures", [(name, round(t, 2)) for name, t in shots])
        with tempfile.TemporaryDirectory() as tmp:
            render(lang, shots, audio, audio_len,
                   os.path.join(OUT, "qassas-explainer-%s.mp4" % lang), tmp)
    if not check and not captions:
        subprocess.check_call(["ffmpeg", "-y", "-loglevel", "error", "-i",
                               os.path.join(HERE, "frames", "06-timeline.png"),
                               "-vf", "scale=1280:-2:" + EXACT, "-q:v", "3", os.path.join(OUT, "poster.jpg")])
    if problems:
        print("\n".join(problems))
        sys.exit(1)
    print("explainer ok")


if __name__ == "__main__":
    main()
