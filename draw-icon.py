"""Render the original PDF-UKep brand mark at Windows icon sizes (Pillow)."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

root = Path(__file__).resolve().parent
mark = Image.new("RGBA", (512, 512))
d = ImageDraw.Draw(mark)
tile = Image.new("L", mark.size)
ImageDraw.Draw(tile).rounded_rectangle((22, 20, 490, 488), 108, fill=255)
shadow = Image.new("L", mark.size)
ImageDraw.Draw(shadow).rounded_rectangle((27, 36, 485, 498), 108, fill=125)
mark.paste("#041a17", (0, 0, 512, 512), shadow.filter(ImageFilter.GaussianBlur(10)))
gradient = Image.new("RGBA", mark.size)
gd = ImageDraw.Draw(gradient)
for y in range(512):
    t = y / 511
    rgb = tuple(round(a+(b-a)*t) for a,b in zip((24, 100, 83), (9, 39, 39)))
    gd.line((0,y,511,y), fill=(*rgb,255))
mark.paste(gradient, (0,0), tile)
d.rounded_rectangle((27,25,485,483), 103, outline="#3b8269", width=4)
# Folded document; chunky strokes remain visible at 16px.
page = [(122,88),(276,88),(373,183),(373,379),(357,397),(136,397),(119,380),(119,104)]
d.polygon([(x,y+11) for x,y in page], fill="#092e29")
d.polygon(page, fill="#f1f8f1")
d.polygon([(276,88),(373,183),(287,183),(276,171)], fill="#a9d3bf")
for x1,x2,y in [(161,258,219),(161,286,250),(161,223,281)]:
    d.rounded_rectangle((x1,y,x2,y+13), 6, fill="#83aa9b")
# Signed seal intersects the page edge, suggesting a verified signature.
d.ellipse((245,269,424,448), fill="#123d35")
d.ellipse((257,280,413,436), fill="#a8efb0")
points = [(298,356),(323,381),(372,333)]
d.line(points, fill="#11493a", width=17, joint="curve")
for x,y in points:
    d.ellipse((x-8,y-8,x+8,y+8), fill="#11493a")
base = mark.resize((256,256), Image.Resampling.LANCZOS)
base.save(root / 'pdf-ukep.ico', sizes=[(n,n) for n in (16,20,24,32,40,48,64,128,256)])

