#!/usr/bin/env python3
"""Собирает иконки Vela из исходного PNG с новогодним лого.

Запуск: python tools/make-icons.py
Нужны Pillow и numpy. Скрипт идемпотентный: перезаписывает ассеты.
"""

from pathlib import Path

import numpy as np
from PIL import Image, ImageChops, ImageDraw, ImageFilter
from scipy import ndimage

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "assets" / "brand" / "logo-source.png"
BRAND = ROOT / "assets" / "brand"
ICONS = ROOT / "src-tauri" / "icons"
RES = ROOT / "src-tauri" / "gen" / "android" / "app" / "src" / "main" / "res"
UI = ROOT / "ui"

V_COLOR = np.array([53, 54, 57], np.float32)
WHITE = np.array([255, 255, 255], np.float32)
YELLOW = np.array([255, 210, 2], np.float32)

# Новогодний декор (снежинки и искры) — отдельные мелкие компоненты.
# Основной знак (V и парус) крупнее порога и остаётся на 100%.
DECOR_KEEP_AREA = 20_000
DECOR_ALPHA = 0.30

ANDROID_LEGACY = {
    "mdpi": 48,
    "hdpi": 72,
    "xhdpi": 96,
    "xxhdpi": 144,
    "xxxhdpi": 192,
}
ANDROID_ADAPTIVE = {
    "mdpi": 108,
    "hdpi": 162,
    "xhdpi": 216,
    "xxhdpi": 324,
    "xxxhdpi": 432,
}


def key_logo() -> Image.Image:
    """Убирает чёрный фон, сохраняя сглаженные края и полупрозрачные снежинки."""
    arr = np.asarray(Image.open(SRC).convert("RGB")).astype(np.float32)
    h, w, _ = arr.shape

    # Тёмный корпус V — крупная однотонная область. Мелкие снежинки и шум
    # отсекаются эрозией, сам корпус её переживает.
    dist_v = np.linalg.norm(arr - V_COLOR, axis=2)
    dark = (dist_v < 70) & (arr.max(axis=2) < 90)
    mask = Image.fromarray((dark * 255).astype(np.uint8), "L")
    mask = mask.filter(ImageFilter.MinFilter(7)).filter(ImageFilter.MaxFilter(7))
    v_mask = np.asarray(mask) > 127

    def fit(color: np.ndarray):
        alpha = np.clip((arr @ color) / (color @ color), 0.0, 1.0)
        residual = np.linalg.norm(arr - alpha[..., None] * color, axis=2)
        return alpha, residual

    a_v, _ = fit(V_COLOR)
    a_w, r_w = fit(WHITE)
    a_y, r_y = fit(YELLOW)

    # Вне корпуса V каждый пиксель — либо белый, либо жёлтый с прозрачностью.
    use_yellow = r_y < r_w
    alpha = np.where(use_yellow, a_y, a_w)
    rgb = np.where(use_yellow[..., None], YELLOW, WHITE)

    # Внутри корпуса V — только серый, иначе тёмные края выцветают в белый.
    alpha = np.where(v_mask, a_v, alpha)
    rgb = np.where(v_mask[..., None], V_COLOR, rgb)

    # Чистый чёрный фон и шум — в ноль.
    alpha = np.where((~v_mask) & (arr.max(axis=2) < 5), 0.0, alpha)
    alpha[alpha < 0.02] = 0.0

    rgba = np.dstack([rgb, alpha * 255.0]).round().astype(np.uint8)

    # Приглушаем только мелкий декор: снежинки и искры. Крупные компоненты
    # (тёмный V и жёлтый парус) сохраняют полную яркость.
    solid = rgba[..., 3] > 8
    labels, count = ndimage.label(solid, structure=np.ones((3, 3), dtype=int))
    if count:
        sizes = np.bincount(labels.ravel())
        sizes[0] = 0
        decor = sizes < DECOR_KEEP_AREA
        dim = decor[labels]
        faded = rgba[..., 3].astype(np.float32)
        faded[dim] *= DECOR_ALPHA
        rgba[..., 3] = np.clip(faded, 0, 255).round().astype(np.uint8)

    return Image.fromarray(rgba, "RGBA")


def trim(im: Image.Image) -> Image.Image:
    box = im.getbbox()
    return im.crop(box) if box else im


def background(size: int) -> Image.Image:
    """Тёмный градиент с едва заметным золотым свечением под парусом."""
    y = np.linspace(0.0, 1.0, size, dtype=np.float32)[:, None]
    x = np.linspace(0.0, 1.0, size, dtype=np.float32)[None, :]
    t = np.clip(x * 0.35 + y * 0.65, 0.0, 1.0)
    top = np.array([31, 32, 36], np.float32)
    bottom = np.array([12, 13, 15], np.float32)
    bg = top * (1.0 - t[..., None]) + bottom * t[..., None]

    yy, xx = np.mgrid[0:size, 0:size].astype(np.float32)
    d = np.sqrt((xx - size * 0.64) ** 2 + (yy - size * 0.46) ** 2)
    glow = np.clip(1.0 - d / (size * 0.46), 0.0, 1.0) ** 2
    bg += np.array([255, 196, 32], np.float32) * (glow * 0.085)[..., None]

    vx = (xx / size - 0.5) * 2.0
    vy = (yy / size - 0.5) * 2.0
    bg *= np.clip(1.0 - 0.16 * (vx**2 + vy**2), 0.0, 1.0)[..., None]
    return Image.fromarray(np.clip(bg, 0, 255).astype(np.uint8), "RGB").convert("RGBA")


def compose_icon(mark: Image.Image, size: int = 1024) -> Image.Image:
    icon = background(size)
    target_w = int(size * 0.762)
    scale = target_w / mark.width
    art = mark.resize((target_w, round(mark.height * scale)), Image.LANCZOS)
    icon.alpha_composite(art, ((size - art.width) // 2, (size - art.height) // 2))
    return icon


def rounded_alpha(size: int, radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (0, 0, size - 1, size - 1), radius=radius, fill=255
    )
    return mask


def circle_alpha(size: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, size - 1, size - 1), fill=255)
    return mask


def save_legacy(icon: Image.Image) -> None:
    for bucket, size in ANDROID_LEGACY.items():
        folder = RES / f"mipmap-{bucket}"
        folder.mkdir(parents=True, exist_ok=True)
        art = icon.resize((size, size), Image.LANCZOS)
        square = art.copy()
        square.putalpha(ImageChops.multiply(square.getchannel("A"), rounded_alpha(size, round(size * 0.19))))
        square.save(folder / "ic_launcher.png")
        round_icon = art.copy()
        round_icon.putalpha(ImageChops.multiply(round_icon.getchannel("A"), circle_alpha(size)))
        round_icon.save(folder / "ic_launcher_round.png")


def save_adaptive(mark: Image.Image) -> None:
    for bucket, size in ANDROID_ADAPTIVE.items():
        folder = RES / f"mipmap-{bucket}"
        folder.mkdir(parents=True, exist_ok=True)

        target_w = int(size * 0.685)
        scale = target_w / mark.width
        art = mark.resize((target_w, round(mark.height * scale)), Image.LANCZOS)
        fg = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        fg.alpha_composite(art, ((size - art.width) // 2, (size - art.height) // 2))
        fg.save(folder / "ic_launcher_foreground.png")

        alpha = np.asarray(mark.getchannel("A")).copy()
        alpha[alpha < 50] = 0
        mono_src = Image.new("RGBA", mark.size, (255, 255, 255, 0))
        mono_src.putalpha(Image.fromarray(alpha, "L"))
        mono_art = mono_src.resize((target_w, round(mark.height * scale)), Image.LANCZOS)
        mono = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        mono.alpha_composite(mono_art, ((size - mono_art.width) // 2, (size - mono_art.height) // 2))
        mono.save(folder / "ic_launcher_monochrome.png")


ADAPTIVE_XML = """<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background" />
    <foreground android:drawable="@mipmap/ic_launcher_foreground" />
{monochrome}</adaptive-icon>
"""

BACKGROUND_XML = """<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:aapt="http://schemas.android.com/aapt"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path android:pathData="M0,0h108v108h-108z">
        <aapt:attr name="android:fillColor">
            <gradient
                android:type="linear"
                android:startX="0"
                android:startY="0"
                android:endX="108"
                android:endY="108">
                <item android:offset="0" android:color="#FF1F2024" />
                <item android:offset="1" android:color="#FF0C0D0F" />
            </gradient>
        </aapt:attr>
    </path>
    <path android:pathData="M0,0h108v108h-108z">
        <aapt:attr name="android:fillColor">
            <gradient
                android:type="radial"
                android:centerX="70"
                android:centerY="46"
                android:gradientRadius="52">
                <item android:offset="0" android:color="#2EFFC420" />
                <item android:offset="1" android:color="#00FFC420" />
            </gradient>
        </aapt:attr>
    </path>
</vector>
"""


def save_adaptive_xml() -> None:
    (RES / "drawable").mkdir(parents=True, exist_ok=True)
    (RES / "drawable" / "ic_launcher_background.xml").write_text(BACKGROUND_XML, encoding="utf-8")

    for api, mono in (("26", ""), ("33", '    <monochrome android:drawable="@mipmap/ic_launcher_monochrome" />\n')):
        folder = RES / f"mipmap-anydpi-v{api}"
        folder.mkdir(parents=True, exist_ok=True)
        for name in ("ic_launcher", "ic_launcher_round"):
            (folder / f"{name}.xml").write_text(ADAPTIVE_XML.format(monochrome=mono), encoding="utf-8")


def main() -> None:
    logo = key_logo()
    full = trim(logo)
    emblem = trim(logo.crop((0, 0, logo.width, 720)))
    full.save(BRAND / "logo-holiday.png")
    emblem.save(BRAND / "logo-mark.png")

    card = background(1024)
    scale = (1024 * 0.82) / full.width
    art = full.resize((round(full.width * scale), round(full.height * scale)), Image.LANCZOS)
    card.alpha_composite(art, ((1024 - art.width) // 2, (1024 - art.height) // 2))
    card.save(BRAND / "logo-card.png")

    icon = compose_icon(emblem)
    icon.save(BRAND / "icon-1024.png")
    icon.save(ICONS / "icon.png")
    icon.save(
        ICONS / "icon.ico",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )

    save_legacy(icon)
    save_adaptive(emblem)
    save_adaptive_xml()

    UI.mkdir(exist_ok=True)
    ui_logo = emblem.resize((320, round(emblem.height * 320 / emblem.width)), Image.LANCZOS)
    ui_logo.save(UI / "logo-mark.png")

    print("icon", icon.size)
    print("emblem", emblem.size)
    print("full", full.size)


if __name__ == "__main__":
    main()
