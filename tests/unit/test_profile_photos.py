"""Images are decoded by content and only metadata-free JPEGs leave the photo service."""
from io import BytesIO

import pytest
from PIL import Image
from starlette.datastructures import UploadFile

from app.routes_profile import MAX_UPLOAD, PHOTO_FORMATS, _photos


@pytest.mark.parametrize("fmt", PHOTO_FORMATS)
def test_photo_formats_and_aspect_ratio(fmt):
    src = BytesIO()
    Image.new("RGB", (120, 80), "green").save(src, fmt)
    thumb, large = _photos(UploadFile(BytesIO(src.getvalue())))
    for payload, shape in ((thumb, (192, 192)), (large, (120, 80))):
        image = Image.open(BytesIO(payload))
        assert image.format == "JPEG" and image.size == shape


def test_phone_photo_size_orientation_and_metadata():
    src = BytesIO()
    exif = Image.Exif()
    exif[274] = 6
    exif[315] = "private"
    Image.new("RGB", (4000, 3000), "green").save(src, "JPEG", exif=exif)
    thumb, large = _photos(UploadFile(BytesIO(src.getvalue())))
    assert Image.open(BytesIO(large)).size == (1200, 1600)
    for photo in (thumb, large):
        assert not Image.open(BytesIO(photo)).getexif() and b"private" not in photo


def test_animated_first_frame_and_transparent_background():
    src = BytesIO()
    Image.new("RGB", (32, 32), "red").save(src, "GIF", save_all=True,
        append_images=[Image.new("RGB", (32, 32), "blue")])
    _, large = _photos(UploadFile(BytesIO(src.getvalue())))
    assert Image.open(BytesIO(large)).getpixel((0, 0))[0] > 240
    src = BytesIO()
    Image.new("RGBA", (32, 32), (0, 0, 0, 0)).save(src, "PNG")
    _, large = _photos(UploadFile(BytesIO(src.getvalue())))
    assert Image.open(BytesIO(large)).getpixel((0, 0)) == (255, 255, 255)


def test_large_uploads_and_invalid_content():
    assert MAX_UPLOAD == 10 * 1024 * 1024
    src = BytesIO()
    Image.new("RGB", (1600, 1100)).save(src, "BMP")
    assert 2 * 1024 * 1024 < len(src.getvalue()) < MAX_UPLOAD
    _photos(UploadFile(BytesIO(src.getvalue())))
    with pytest.raises(ValueError):
        _photos(UploadFile(BytesIO(src.getvalue()), size=MAX_UPLOAD + 1))
    _photos(UploadFile(BytesIO(src.getvalue().ljust(MAX_UPLOAD, b"\0"))))
    with pytest.raises(ValueError):
        _photos(UploadFile(BytesIO(src.getvalue().ljust(MAX_UPLOAD + 1, b"\0"))))
    with pytest.raises(OSError):
        _photos(UploadFile(BytesIO(b"<svg/>"), filename="looks-like-a-photo.jpg"))
