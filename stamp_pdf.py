import io, os
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from pypdf import PdfWriter
from pdfsign import reader, unsigned_copy
from stamp_info import clean_name

FONT='SignersCyrillic'

def _font():
    if FONT in pdfmetrics.getRegisteredFontNames(): return FONT
    candidates=[Path(os.environ.get('WINDIR',r'C:\Windows'))/'Fonts'/name
                for name in ('segoeui.ttf','arial.ttf')]
    candidates.append(Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'))
    if os.name!='nt':
        candidates.extend(sorted(Path('/usr/share/fonts').glob('**/DejaVuSans.ttf')))
    for p in candidates:
        if p.is_file():
            pdfmetrics.registerFont(TTFont(FONT,str(p)))
            return FONT
    raise ValueError('Не найден системный шрифт для плашки.')

def _lines(text,font,size,width):
    text=clean_name(text)
    line=''
    for char in text:
        if line and pdfmetrics.stringWidth(line+char,font,size)>width:
            yield line.rstrip();line=char.lstrip()
        else: line+=char
    if line: yield line

def stamp_pages(rows,failed,*,preview):
    if not rows: raise ValueError('Нет сведений о подписантах.')
    font=_font()
    result=io.BytesIO()
    c=canvas.Canvas(result,pagesize=A4,pageCompression=1)
    c.setTitle('Сведения об электронных подписях')
    w,h=A4; left=44
    kinds={'current':'Новая электронная подпись',
           'embedded':'Ранее встроенная подпись',
           'detached':'Ранее отдельная подпись'}
    def header():
        c.setFillColor(colors.HexColor('#17324A'));c.roundRect(left,h-138,w-2*left,96,10,stroke=0,fill=1)
        c.setFillColor(colors.white);c.setFont(font,21)
        c.drawString(left+19,h-76,'Сведения о подписантах')
        c.setFont(font,11)
        c.drawString(left+19,h-98,'Копия для просмотра' if preview else 'Приложение к подписанному PDF')
        if preview: c.drawString(left+19,h-116,'Эта копия не заменяет оригинал и файлы подписи.')
        return h-162
    y=header()
    for row in rows:
        holder=list(_lines('Владелец: '+row.name,font,12,w-2*left-36))
        if not holder: continue
        serial=list(_lines('Сертификат: '+(row.serial or 'не указан'),font,10,w-2*left-36))
        validity=('Действителен с '+row.valid_from+' по '+row.valid_to
                  if row.valid_from and row.valid_to else 'Срок действия не прочитан')
        texts=[(x,12) for x in holder]+[(x,10) for x in serial]+[(validity,10)]
        if row.has_timestamp:
            texts.append(('Метка времени есть в подписи; здесь не отображается.',9))
        height=65+17*len(texts)
        if y-height<76:
            c.showPage();y=header()
        c.setStrokeColor(colors.HexColor('#274761'));c.setFillColor(colors.HexColor('#F7FAFC'))
        c.roundRect(left,y-height,w-2*left,height-5,6,stroke=1,fill=1)
        c.setFillColor(colors.HexColor('#17324A'));c.setFont(font,11)
        c.drawString(left+16,y-26,'ДОКУМЕНТ ПОДПИСАН ЭЛЕКТРОННОЙ ПОДПИСЬЮ')
        c.setFont(font,9);c.drawString(left+16,y-43,kinds[row.kind])
        for index,(line,size) in enumerate(texts):
            c.setFont(font,size);c.drawString(left+16,y-62-17*index,line)
        y-=height+10

    if failed:
        if y<100:c.showPage();y=header()
        c.setFillColor(colors.HexColor('#65461F')); c.setFont(font,10)
        c.drawString(left,y-10,f'Подписей, которые не удалось прочитать или сопоставить: {failed}.')
    c.setFillColor(colors.HexColor('#415567'));c.setFont(font,9)
    c.drawString(left,42,'Имена взяты из сертификатов; это не заключение о доверии к сертификатам.')
    c.save()
    return result.getvalue()

def visible_copy(source,pages):
    w=PdfWriter(clone_from=reader(unsigned_copy(source)),strict=True)
    for p in reader(pages).pages: w.add_page(p)
    out=io.BytesIO();w.write(out);result=out.getvalue()
    from pdfsign import inspection
    if inspection(result): raise ValueError('Не удалось отделить копию для просмотра.')
    return result
