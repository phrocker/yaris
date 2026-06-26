"""Image metadata extraction.

Included to demonstrate that the topology is not PDF-shaped. Image decoders
are a textbook case for this pattern: ImageMagick and libpng have both shipped
remote-code-execution bugs reachable from an ordinary-looking upload.

Decoding is capped by Pillow's own decompression-bomb guard in addition to the
child's address-space limit.
"""

from __future__ import annotations

import io
import os

MAX_PIXELS = int(os.environ.get("YARIS_IMAGE_MAX_PIXELS", str(50_000_000)))


def parse(data: bytes) -> dict:
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS

    with Image.open(io.BytesIO(data)) as img:
        img.verify()

    # verify() consumes the file object, so reopen to read properties.
    with Image.open(io.BytesIO(data)) as img:
        return {
            "format": img.format,
            "mode": img.mode,
            "width": img.width,
            "height": img.height,
        }
