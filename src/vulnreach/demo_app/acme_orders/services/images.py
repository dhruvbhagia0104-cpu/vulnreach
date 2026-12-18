from PIL import Image


def make_thumbnail(upload, dest: str) -> None:
    with Image.open(upload) as img:
        img.thumbnail((256, 256))
        img.save(dest)


def legacy_brightness(path: str, expr: str):
    """Old admin feature, no longer wired to any route."""
    from PIL import ImageMath
    with Image.open(path) as img:
        return ImageMath.eval(expr, a=img)
