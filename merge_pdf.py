"""Assemble source files and optionally sign the complete result before saving."""

import codecs
import io
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

from PIL import Image, ImageOps, ImageSequence, UnidentifiedImageError
from pypdf import PdfReader, PdfWriter
from pypdf.errors import PdfReadError
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.utils import ImageReader
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

from pdfsign import LIMIT, publish, reader, sign_embedded, unsigned_copy


IMAGE_TYPES = {'.jpg', '.jpeg', '.jfif', '.png', '.bmp', '.gif', '.webp', '.tif', '.tiff'}
OFFICE_TYPES = {'.doc', '.docx', '.odt', '.rtf', '.xls', '.xlsx', '.ods', '.ppt', '.pptx', '.odp'}
SUPPORTED_TYPES = IMAGE_TYPES | OFFICE_TYPES | {'.txt', '.pdf'}


def find_libreoffice():
    names = ('soffice.com', 'soffice.exe') if os.name == 'nt' else ('libreoffice', 'soffice')
    for name in names:
        if path := shutil.which(name):
            return Path(path).absolute()
    if os.name == 'nt':
        import winreg

        for variable in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432'):
            if root := os.environ.get(variable):
                for name in names:
                    path = Path(root) / 'LibreOffice' / 'program' / name
                    if path.is_file():
                        return path
        key = r'Software\Microsoft\Windows\CurrentVersion\App Paths\soffice.exe'
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                with winreg.OpenKey(hive, key) as registration:
                    path = Path(winreg.QueryValueEx(registration, None)[0].strip('"'))
                console = path.with_suffix('.com')
                if console.is_file():
                    return console
                if path.is_file():
                    return path
            except OSError:
                continue
    return None


def office_pdf(program, source, out, profile):
    if os.name == 'nt' and getattr(sys, 'frozen', False):
        import ctypes

        ctypes.windll.kernel32.SetDllDirectoryW(None)
    out.mkdir()
    user = profile / 'user'
    if not user.is_dir():
        user.mkdir(parents=True)
        (user / 'registrymodifications.xcu').write_text(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<oor:items xmlns:oor="http://openoffice.org/2001/registry">'
            '<item oor:path="/org.openoffice.Office.Common/Security/Scripting">'
            '<prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>3</value></prop>'
            '</item></oor:items>',
            encoding='utf-8',
        )
    try:
        result = subprocess.run(
            [str(program), f'-env:UserInstallation={profile.as_uri()}', '--headless', '--norestore',
             '--convert-to', 'pdf', '--outdir', str(out), str(source)],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=180, check=False,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
        )
    except subprocess.TimeoutExpired as error:
        raise ValueError('LibreOffice не завершил преобразование за 3 минуты.') from error
    pdf = out / (source.stem + '.pdf')
    if result.returncode or not pdf.is_file() or not pdf.stat().st_size:
        raise ValueError('LibreOffice не создал PDF. Проверьте, открывается ли документ в LibreOffice.')
    return pdf


def read_text(source):
    data = source.read_bytes()
    try:
        if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
            text = data.decode('utf-32')
        elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            text = data.decode('utf-16')
        else:
            try:
                text = data.decode('utf-8-sig')
            except UnicodeDecodeError:
                text = data.decode('cp1251')
        if '\0' in text:
            raise ValueError('Сохраните текстовый файл в UTF-8.')
        return text
    except UnicodeDecodeError as error:
        raise ValueError('Сохраните текстовый файл в UTF-8.') from error


def text_font():
    family = 'MergeTextCyrillic'
    if family in pdfmetrics.getRegisteredFontNames():
        return family
    win = Path(os.environ.get('WINDIR', r'C:\Windows')) / 'Fonts'
    for path in (win / 'consola.ttf', win / 'cour.ttf',
                 Path('/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf'),
                 Path('/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf')):
        if path.is_file():
            pdfmetrics.registerFont(TTFont(family, str(path)))
            return family
    raise ValueError('Для преобразования TXT нужен системный шрифт с кириллицей.')


def text_pdf(source, destination):
    content = read_text(source)
    font = text_font()
    width, height = A4
    margin, size, leading = 46, 10.5, 15
    columns = int((width - 2 * margin) / pdfmetrics.stringWidth('M', font, size))
    wrap = textwrap.TextWrapper(width=columns, replace_whitespace=False,
                                drop_whitespace=False, break_on_hyphens=False)
    canvas = Canvas(str(destination), pagesize=A4, pageCompression=1)
    canvas.setFont(font, size)
    y = height - margin - size
    for line in content.splitlines() or ['']:
        for segment in wrap.wrap(line.expandtabs(4)) or ['']:
            if y < margin:
                canvas.showPage()
                canvas.setFont(font, size)
                y = height - margin - size
            canvas.drawString(margin, y, segment)
            y -= leading
    canvas.showPage()
    canvas.save()


def image_pdf(source, destination):
    canvas = Canvas(str(destination), pagesize=A4, pageCompression=1)
    with Image.open(source) as original:
        frames = ImageSequence.Iterator(original) if original.format == 'TIFF' else (original,)
        for frame in frames:
            orientation = frame.getexif().get(274, 1)
            with ImageOps.exif_transpose(frame) as image:
                width, height = image.size
                paper_width, paper_height = landscape(A4) if width > height else A4
                factor = min((paper_width - 36) / width, (paper_height - 36) / height)
                w, h = width * factor, height * factor
                if original.format == 'JPEG' and orientation == 1 and image.mode in ('L', 'RGB'):
                    embedded = ImageReader(str(source))
                elif original.format == 'JPEG':
                    with io.BytesIO() as data:
                        image.convert('RGB').save(data, format='JPEG', quality=94)
                        embedded = ImageReader(io.BytesIO(data.getvalue()))
                else:
                    embedded = ImageReader(image.convert('RGBA' if image.has_transparency_data else 'RGB'))
                canvas.setPageSize((paper_width, paper_height))
                canvas.drawImage(embedded, (paper_width - w) / 2, (paper_height - h) / 2, w, h, mask='auto')
                canvas.showPage()
    canvas.save()


def append_pages(writer, pdf, index):
    with pdf.open('rb') as stream, PdfReader(stream) as source:
        if source.is_encrypted:
            raise ValueError('PDF защищён паролем. Добавьте копию без пароля.')
        if not len(source.pages):
            raise ValueError('PDF не содержит страниц.')
        form = source.root_object.get('/AcroForm')
        if form and '/XFA' in form.get_object():
            raise ValueError('Формы XFA нельзя безопасно объединить.')
        signed = '/Perms' in source.root_object or any(
            field.get('/FT') == '/Sig' for field in (source.get_fields() or {}).values()
        )
        if signed:
            with reader(unsigned_copy(pdf.read_bytes())) as clean:
                append_document(writer, clean, index)
        else:
            append_document(writer, source, index)


def append_document(writer, document, index):
    if document.get_fields():
        document.add_form_topname(f'File{index}')
    writer.append(document)
    writer.reset_translation(document)


def assemble(sources, destination, *, signer=None, stamp=None, on_status=None):
    sources = [Path(source).absolute() for source in sources]
    destination = Path(destination)
    if not sources or destination.suffix.lower() != '.pdf':
        raise ValueError('Выберите исходные файлы и имя результата с расширением .pdf.')
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f'Файл «{destination.name}» уже существует. Выберите другое имя.')
    for source in sources:
        if source.suffix.lower() not in SUPPORTED_TYPES:
            raise ValueError(f'Формат файла «{source.name}» не поддерживается.')

    office = find_libreoffice() if any(path.suffix.lower() in OFFICE_TYPES for path in sources) else None
    writer = PdfWriter()
    with tempfile.TemporaryDirectory(prefix='pukm-', ignore_cleanup_errors=True) as directory:
        work = Path(directory).absolute()
        for index, source in enumerate(sources, 1):
            if on_status is not None:
                on_status(f'{index} из {len(sources)} · {source.name}')
            extension = source.suffix.lower()
            pdf = work / f'{index}.pdf'
            try:
                if not source.is_file():
                    raise ValueError('Файл не найден или недоступен.')
                if extension == '.pdf':
                    pdf = source
                elif extension == '.txt':
                    text_pdf(source, pdf)
                elif extension in IMAGE_TYPES:
                    image_pdf(source, pdf)
                else:
                    if office is None:
                        raise ValueError('Для офисных документов нужен установленный LibreOffice.')
                    pdf = office_pdf(office, source, work / str(index), work / 'lo')
                append_pages(writer, pdf, index)
            except (PdfReadError, UnidentifiedImageError, Image.DecompressionBombError) as error:
                raise ValueError(f'Не удалось прочитать «{source.name}». Проверьте, открывается ли файл.') from error
            except (OSError, ValueError) as error:
                raise ValueError(f'«{source.name}» — {error}') from error
    with io.BytesIO() as output:
        writer.write(output)
        data = output.getvalue()
    if signer is not None:
        if len(data) > LIMIT:
            raise ValueError('Собранный PDF превышает 10 МБ. Уменьшите размер файлов или сохраните PDF без подписи.')
        if on_status is not None:
            on_status('Подписание итогового PDF…')
        data = sign_embedded(data, signer, stamp=stamp)
    if on_status is not None:
        on_status('Сохранение итогового PDF…')
    try:
        publish(destination, data)
    except FileExistsError as error:
        raise FileExistsError(f'Файл «{destination.name}» уже существует. Выберите другое имя.') from error
    return len(writer.pages)
