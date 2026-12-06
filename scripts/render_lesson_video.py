"""Render narrated HD MP4 walkthrough videos from JN Cyber Labs lesson JSON files.

Usage:
    python scripts/render_lesson_video.py docs/lessons/walkthroughs/lesson-01.json --lang pt
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH = 1280
HEIGHT = 720
BG_MIDNIGHT = (8, 15, 27)
CARD_GRAPHITE = (19, 30, 46)
BORDER_BLUE = (30, 50, 75)
CYAN = (34, 211, 238)
ICE_WHITE = (241, 245, 249)
MUTED = (148, 163, 184)
AMBER = (251, 191, 36)
HIGHLIGHT_BG = (16, 52, 74)
TERM_BG = (6, 11, 21)
GREEN = (52, 211, 153)


def _load_font(size: int, mono: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = (
        [
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/Monaco.ttf",
            "/Library/Fonts/Courier New.ttf",
        ]
        if mono
        else [
            "/System/Library/Fonts/SFNS.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
        ]
    )
    for font_path in candidates:
        if Path(font_path).exists():
            try:
                return ImageFont.truetype(font_path, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


def _render_slide(lesson: dict, step: dict, total_steps: int, out_png: Path) -> None:
    img = Image.new("RGB", (WIDTH, HEIGHT), BG_MIDNIGHT)
    draw = ImageDraw.Draw(img)

    font_brand = _load_font(18)
    font_title = _load_font(30)
    font_label = _load_font(15)
    font_body = _load_font(19)
    font_code = _load_font(18, mono=True)
    font_term = _load_font(16, mono=True)

    # Top header bar
    draw.rectangle([0, 0, WIDTH, 68], fill=(6, 11, 21))
    draw.line([0, 68, WIDTH, 68], fill=BORDER_BLUE, width=2)
    draw.rounded_rectangle([32, 16, 74, 54], radius=8, outline=CYAN, width=2, fill=CARD_GRAPHITE)
    draw.text((42, 25), "JN", fill=CYAN, font=font_brand)
    draw.text((88, 18), "JN CYBER LABS · GUIDED LESSON WALKTHROUGH", fill=CYAN, font=font_label)
    draw.text((88, 38), lesson.get("module", ""), fill=MUTED, font=font_label)

    step_badge = f"STEP {step['step']} / {total_steps}"
    draw.rounded_rectangle([WIDTH - 175, 19, WIDTH - 32, 51], radius=16, fill=(14, 42, 60), outline=CYAN, width=1)
    draw.text((WIDTH - 150, 27), step_badge, fill=CYAN, font=font_label)

    # Step title & target file
    draw.text((40, 88), step["title"], fill=ICE_WHITE, font=font_title)
    draw.text((40, 128), f"File: {step['file']}", fill=CYAN, font=font_term)

    # Left panel: Code block
    code_box = [40, 162, 810, 520]
    draw.rounded_rectangle(code_box, radius=12, fill=CARD_GRAPHITE, outline=BORDER_BLUE, width=2)
    draw.text((58, 176), "CODE FOCUS", fill=MUTED, font=font_label)

    highlights = set(step.get("highlight_lines", []))
    y = 208
    for idx, line in enumerate(step.get("code_lines", []), start=1):
        if idx in highlights:
            draw.rectangle([48, y - 4, 802, y + 26], fill=HIGHLIGHT_BG)
            draw.rectangle([48, y - 4, 53, y + 26], fill=CYAN)
        line_num = f"{idx:02d}"
        draw.text((62, y), line_num, fill=CYAN if idx in highlights else MUTED, font=font_code)
        trimmed = line if len(line) <= 66 else line[:63] + "..."
        draw.text((98, y), trimmed, fill=ICE_WHITE, font=font_code)
        y += 32

    # Right panel: Why This Matters
    why_box = [830, 162, WIDTH - 40, 520]
    draw.rounded_rectangle(why_box, radius=12, fill=CARD_GRAPHITE, outline=BORDER_BLUE, width=2)
    draw.text((850, 178), "WHY THIS MATTERS (SECURITY)", fill=AMBER, font=font_label)

    wrapped = textwrap.wrap(step.get("why", ""), width=34)
    wy = 212
    for wline in wrapped[:11]:
        draw.text((850, wy), wline, fill=ICE_WHITE, font=font_body)
        wy += 26

    # Bottom panel: Terminal output
    term_box = [40, 540, WIDTH - 40, HEIGHT - 32]
    draw.rounded_rectangle(term_box, radius=12, fill=TERM_BG, outline=BORDER_BLUE, width=2)
    draw.text((58, 554), "TERMINAL PREVIEW", fill=GREEN, font=font_label)

    ty = 582
    for tline in step.get("terminal", "").splitlines()[:4]:
        color = CYAN if tline.startswith("$") else ICE_WHITE
        draw.text((58, ty), tline[:115], fill=color, font=font_term)
        ty += 24

    img.save(out_png)


def _pick_voice(lang: str) -> str:
    preferred = (
        ["Luciana", "Eddy (Portuguese (Brazil))", "Flo (Portuguese (Brazil))"]
        if lang == "pt"
        else ["Samantha", "Reed (English (US))", "Eddy (English (US))"]
    )
    available = subprocess.check_output(["say", "-v", "?"], text=True)
    for voice in preferred:
        if voice in available:
            return voice
    return "Samantha"


def render_lesson_video(lesson_json: Path, output_mp4: Path, lang: str = "pt") -> Path:
    """Generate a narrated HD MP4 walkthrough video from a lesson JSON definition."""
    if not shutil.which("ffmpeg"):
        raise RuntimeError("ffmpeg is not installed. Install it via 'brew install ffmpeg'.")

    lesson = json.loads(lesson_json.read_text(encoding="utf-8"))
    steps = lesson.get("steps", [])
    if not steps:
        raise ValueError("Lesson file has no steps.")

    voice = _pick_voice(lang)
    output_mp4.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        segment_paths: list[Path] = []

        for step in steps:
            idx = step["step"]
            png_path = tmp / f"slide_{idx:02d}.png"
            aiff_path = tmp / f"voice_{idx:02d}.aiff"
            seg_mp4 = tmp / f"seg_{idx:02d}.mp4"

            _render_slide(lesson, step, len(steps), png_path)

            narration = (
                step.get("narration_pt") if lang == "pt" else step.get("narration_en")
            ) or step.get("why", "")
            subprocess.run(
                ["say", "-v", voice, "-r", "185", "-o", str(aiff_path), narration],
                check=True,
            )

            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-loglevel",
                    "error",
                    "-loop",
                    "1",
                    "-i",
                    str(png_path),
                    "-i",
                    str(aiff_path),
                    "-c:v",
                    "libx264",
                    "-tune",
                    "stillimage",
                    "-pix_fmt",
                    "yuv420p",
                    "-c:a",
                    "aac",
                    "-b:a",
                    "128k",
                    "-shortest",
                    "-movflags",
                    "+faststart",
                    str(seg_mp4),
                ],
                check=True,
            )
            segment_paths.append(seg_mp4)

        concat_list = tmp / "concat.txt"
        concat_list.write_text(
            "\n".join(f"file '{p.as_posix()}'" for p in segment_paths) + "\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "ffmpeg",
                "-y",
                "-loglevel",
                "error",
                "-f",
                "concat",
                "-safe",
                "0",
                "-i",
                str(concat_list),
                "-c",
                "copy",
                "-movflags",
                "+faststart",
                str(output_mp4),
            ],
            check=True,
        )

    return output_mp4


def main() -> None:
    parser = argparse.ArgumentParser(description="Render JN Cyber Labs HD lesson walkthrough MP4.")
    parser.add_argument("lesson_json", type=Path, help="Path to lesson walkthrough JSON.")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output .mp4 path (defaults to labs/media/<lesson-id>-walkthrough.mp4).",
    )
    parser.add_argument("--lang", choices=["pt", "en"], default="pt", help="Narration language.")
    args = parser.parse_args()

    lesson_data = json.loads(args.lesson_json.read_text(encoding="utf-8"))
    lesson_id = lesson_data.get("id", args.lesson_json.stem)
    out = args.output or (Path("labs/media") / f"{lesson_id}-walkthrough.mp4")

    rendered = render_lesson_video(args.lesson_json, out, lang=args.lang)
    print(f"Rendered video: {rendered}")


if __name__ == "__main__":
    main()
