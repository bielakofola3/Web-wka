from io import BytesIO
import os
from pathlib import Path
import re
import uuid

from fastapi import HTTPException, UploadFile
from PIL import Image, UnidentifiedImageError

MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MiB
Image.MAX_IMAGE_PIXELS = 25_000_000  # Ochrona przed decompression bomb

ALLOWED_FORMATS = {
    "JPEG": (".jpg", "image/jpeg"),
    "PNG": (".png", "image/png"),
    "WEBP": (".webp", "image/webp"),
}

SAFE_FILENAME_RE = re.compile(r"^[a-f0-9]{32}\.(jpg|png|webp)$")


def get_upload_dir() -> Path:
    upload_dir = Path(os.getenv("UPLOAD_DIR", "uploads")).resolve()
    upload_dir.mkdir(parents=True, exist_ok=True)
    return upload_dir


def save_post_image(upload: UploadFile) -> str:
    raw = upload.file.read(MAX_IMAGE_BYTES + 1)
    if len(raw) == 0:
        raise HTTPException(status_code=400, detail="Przesłany plik jest pusty.")
    if len(raw) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="Plik jest za duży (maksymalnie 5 MB).")

    try:
        with Image.open(BytesIO(raw)) as img:
            img_format = img.format
            if img_format not in ALLOWED_FORMATS:
                raise HTTPException(
                    status_code=400,
                    detail="Dozwolone są wyłącznie obrazy JPEG, PNG oraz WEBP.",
                )
            img.load()
            ext, _ = ALLOWED_FORMATS[img_format]
            filename = f"{uuid.uuid4().hex}{ext}"
            dest = get_upload_dir() / filename

            # Ponowny zapis usuwa metadane EXIF i unieszkodliwia pliki poligloty
            if img_format == "JPEG" and img.mode not in ("RGB", "L"):
                img = img.convert("RGB")
            img.save(dest, format=img_format)
    except HTTPException:
        raise
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as exc:
        raise HTTPException(
            status_code=400,
            detail="Nieprawidłowy lub uszkodzony plik graficzny.",
        ) from exc

    return filename


def resolve_upload_path(filename: str) -> tuple[Path, str]:
    if not SAFE_FILENAME_RE.fullmatch(filename):
        raise HTTPException(status_code=404, detail="Not Found")

    upload_dir = get_upload_dir()
    file_path = (upload_dir / filename).resolve()
    if file_path.parent != upload_dir or not file_path.is_file():
        raise HTTPException(status_code=404, detail="Not Found")

    ext = file_path.suffix.lower()
    media_type = next(mime for e, mime in ALLOWED_FORMATS.values() if e == ext)
    return file_path, media_type


def delete_post_image(filename: str | None) -> None:
    if not filename or not SAFE_FILENAME_RE.fullmatch(filename):
        return
    upload_dir = get_upload_dir()
    file_path = (upload_dir / filename).resolve()
    if file_path.parent == upload_dir and file_path.is_file():
        file_path.unlink(missing_ok=True)