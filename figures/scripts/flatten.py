"""Flattens the figure PNGs to opaque greyscale (no alpha channel), for print."""
import glob
from PIL import Image
for f in glob.glob("../fig*.png"):
    im = Image.open(f).convert("RGBA"); bg = Image.new("RGBA", im.size, (255, 255, 255, 255)); bg.alpha_composite(im)
    bg.convert("L").save(f)
