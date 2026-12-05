"""Server-side PDF rasterisation for view-only previews.

View-only recipients must never receive the original PDF bytes: if they do, the
browser's PDF viewer exposes its own download/save button. Instead we render
each page to a PNG and watermark it with the viewer's identity.
"""

import io
import math

import pypdfium2 as pdfium
from PIL import Image, ImageDraw, ImageFont

RENDER_SCALE = 2.0
MAX_RENDER_LONG_EDGE = 3000
MAX_RENDER_PIXELS = 12_000_000
MAX_IMAGE_PIXELS = 40_000_000
MAX_IMAGE_LONG_EDGE = 2000


class PreviewError(Exception):
    pass


def _open(data):
    try:
        return pdfium.PdfDocument(data)
    except Exception as exc:  # pragma: no cover - provider specific
        raise PreviewError('Could not read the PDF.') from exc


def page_count(data):
    pdf = _open(data)
    try:
        return len(pdf)
    finally:
        pdf.close()


def _font(size):
    for name in ('DejaVuSans.ttf', 'arial.ttf', 'Arial.ttf'):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    try:
        return ImageFont.load_default(size=size)
    except TypeError:  # pragma: no cover - older Pillow
        return ImageFont.load_default()


def _watermark(image, text):
    layer = Image.new('RGBA', image.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    font = _font(max(14, image.width // 45))
    left, top, right, bottom = draw.textbbox((0, 0), text, font=font)
    text_width = right - left
    text_height = bottom - top
    step_x = text_width + max(80, image.width // 6)
    step_y = text_height + max(80, image.height // 8)

    for y in range(0, image.height, step_y):
        for x in range(-image.width, image.width * 2, step_x):
            draw.text((x, y), text, font=font, fill=(15, 23, 42, 60))

    return Image.alpha_composite(image, layer)


def render_page_png(data, index, watermark=None):
    pdf = _open(data)
    try:
        total = len(pdf)
        if index < 0 or index >= total:
            raise PreviewError('Page out of range.')

        page = pdf[index]
        width, height = page.get_size()
        if width <= 0 or height <= 0:
            raise PreviewError('Page has invalid dimensions.')

        # A malicious PDF can declare an enormous page. Cap both the longest
        # edge and total pixel count so a view-only preview cannot exhaust
        # server memory.
        scale = RENDER_SCALE
        scale = min(scale, MAX_RENDER_LONG_EDGE / max(width, height))
        scale = min(
            scale,
            math.sqrt(MAX_RENDER_PIXELS / (width * height)),
        )
        if scale <= 0:
            raise PreviewError('Page is too large to preview.')

        bitmap = page.render(scale=scale)
        image = bitmap.to_pil().convert('RGBA')

        if watermark:
            image = _watermark(image, watermark)

        buffer = io.BytesIO()
        image.convert('RGB').save(buffer, format='PNG', optimize=True)
        return buffer.getvalue()
    except PreviewError:
        raise
    except Exception as exc:  # pragma: no cover - provider specific
        raise PreviewError('Could not render the PDF page.') from exc
    finally:
        pdf.close()


def render_image_png(data, watermark=None):
    """Return a watermarked, size-capped PNG for a view-only image."""
    try:
        image = Image.open(io.BytesIO(data))
        if image.width * image.height > MAX_IMAGE_PIXELS:
            raise PreviewError('Image is too large to preview.')
        image.load()
        image = image.convert('RGBA')
        image.thumbnail(
            (MAX_IMAGE_LONG_EDGE, MAX_IMAGE_LONG_EDGE),
            Image.LANCZOS,
        )

        if watermark:
            image = _watermark(image, watermark)

        buffer = io.BytesIO()
        image.convert('RGB').save(buffer, format='PNG', optimize=True)
        return buffer.getvalue()
    except PreviewError:
        raise
    except Exception as exc:  # pragma: no cover - provider specific
        raise PreviewError('Could not render the image.') from exc
