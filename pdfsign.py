import io, os, re, secrets, sys, tempfile
from dataclasses import dataclass
from pathlib import Path
from pypdf import PdfReader, PdfWriter
from pypdf.generic import (ArrayObject, ByteStringObject, DictionaryObject, NameObject,
                            NumberObject, TextStringObject)

LIMIT=10*1024*1024
CAP=65536
N=NameObject

def reader(data):
    if not data.startswith(b'%PDF-'):
        raise ValueError('Файл не является PDF.')
    r=PdfReader(io.BytesIO(data), strict=True)
    if r.is_encrypted:
        raise ValueError('PDF защищён паролем.')
    return r

@dataclass(frozen=True)
class Draft:
    data: bytes
    start: int
    end: int
    name: str
    def payload(self):
        return self.data[:self.start]+self.data[self.end:]
    def finish(self, cms):
        if not cms or len(cms)>CAP or cms[0]!=0x30:
            raise ValueError('Неверный размер или формат подписи.')
        return (self.data[:self.start+1]+cms.hex().encode().ljust(CAP*2,b'0')
                +self.data[self.end-1:])

def incremental_writer(r):
    w=PdfWriter(r, incremental=True)
    # Reserve previous xref stream IDs too; pypdf clones only regular objects.
    old_size=int(r.trailer['/Size'])
    if not 1<=old_size<=1_000_000: raise ValueError('Недопустимый размер таблицы объектов PDF.')
    w._objects.extend([None]*max(0,old_size-1-len(w._objects)))
    return w

def prepare(source,*,stamp_pages=None):
    r=reader(source)
    fields=r.get_fields() or {}
    if '/Perms' in r.root_object:
        raise SigningRestricted('В PDF есть правила сертификации. Добавление подписи в этом режиме не выполняется.')
    for f in fields.values():
        if f.get('/FT')!='/Sig' or not f.get('/V'): continue
        field_ref=getattr(f,'indirect_reference',None)
        field=field_ref.get_object() if field_ref else f
        if '/Reference' in f['/V'] or '/Lock' in field or '/Lock' in f:
            raise SigningRestricted('В PDF есть ограничения существующей подписи. Используйте штатный редактор для такого файла.')
    if any(x.error for x in inspection(source)):
        raise ValueError('Не удалось прочитать существующую подпись. Исходный PDF не изменён.')
    w=incremental_writer(r)
    if not len(w.pages):
        raise ValueError('PDF не содержит страниц.')
    if stamp_pages is not None:
        for extra in reader(stamp_pages).pages: w.add_page(extra)
    name='KOD_Sign_'+secrets.token_hex(16)
    reserved=secrets.token_bytes(CAP)
    markers=[NumberObject(1_000_000_000+secrets.randbelow(8_000_000_000)) for _ in range(3)]
    range_obj=ArrayObject([NumberObject(0),*markers])
    buf=io.BytesIO();range_obj.write_to_stream(buf); needle=b'/ByteRange '+buf.getvalue()
    sig=DictionaryObject({N('/Type'):N('/Sig'),N('/Filter'):N('/CryptoPro PDF'),
                          N('/SubFilter'):N('/adbe.pkcs7.detached'),
                          N('/Contents'):ByteStringObject(reserved),N('/ByteRange'):range_obj})
    page=w.pages[0]
    field=DictionaryObject({N('/Type'):N('/Annot'),N('/Subtype'):N('/Widget'),
                            N('/FT'):N('/Sig'),N('/T'):TextStringObject(name),
                            N('/F'):NumberObject(132),
                            N('/Rect'):ArrayObject([NumberObject(0) for _ in range(4)]),
                            N('/P'):page.indirect_reference,N('/V'):w._add_object(sig)})
    ref=w._add_object(field)
    if '/Annots' not in page: page[N('/Annots')]=ArrayObject()
    page['/Annots'].append(ref)
    if '/AcroForm' not in w.root_object:
        w.root_object[N('/AcroForm')]=w._add_object(DictionaryObject({N('/Fields'):ArrayObject()}))
    form=w.root_object['/AcroForm']
    form[N('/SigFlags')]=NumberObject(int(form.get('/SigFlags',0))|3)
    if '/Fields' not in form: form[N('/Fields')]=ArrayObject()
    form['/Fields'].append(ref)
    buf=io.BytesIO();w.write(buf); out=buf.getvalue()
    slot=b'<'+reserved.hex().encode()+b'>'
    if not out.startswith(source) or out.count(slot)!=1 or out.count(needle)!=1:
        raise ValueError('Не удалось безопасно подготовить PDF.')
    start=out.index(slot); end=start+len(slot)
    new_range=('[ 0 %010d %010d %010d ]'%(start,end,len(out)-end)).encode()
    patch=b'/ByteRange '+new_range
    if len(patch)!=len(needle) or min(start,end,len(out)-end)<=0:
        raise ValueError('Ошибочные границы подписи.')
    return Draft(out.replace(needle,patch,1),start,end,name)

def extract(data,name):
    sig=(reader(data).get_fields() or {})[name]['/V']
    a,b,c,d=map(int,sig['/ByteRange'])
    if a!=0 or not (0<b<c<len(data)) or c+d!=len(data) or data[b:b+1]!=b'<' or data[c-1:c]!=b'>':
        raise ValueError('Ошибочные границы подписи.')
    raw=bytes.fromhex(data[b+1:c-1].decode('ascii'))
    if raw[0]!=0x30: raise ValueError('Не найден контейнер подписи.')
    total=der_length(raw)
    if total>len(raw) or any(raw[total:]): raise ValueError('Неверное заполнение контейнера.')
    return data[:b]+data[c:],raw[:total]

def rename_noreplace(source,dest):
    if os.name=='nt':
        os.rename(source,dest)
        return
    if not sys.platform.startswith('linux'):
        raise OSError('Операция поддерживается в Windows и Linux.')
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    rename=libc.renameat2
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    rename.restype=ctypes.c_int
    # AT_FDCWD, RENAME_NOREPLACE: replace neither directories nor symlinks.
    if rename(-100,os.fsencode(source),-100,os.fsencode(dest),1)!=0:
        err=ctypes.get_errno()
        raise OSError(err,os.strerror(err),os.fspath(dest))


def publish(dest,data):
    fd,temp=tempfile.mkstemp(prefix='.pdf-ukep-',dir=dest.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data);f.flush();os.fsync(f.fileno())
        if os.name=='nt':
            os.rename(temp,dest)  # Windows rename is create-only.
        else:
            os.link(temp,dest)
    finally:
        Path(temp).unlink(missing_ok=True)

def stamp_unsigned_detached(source,pages):
    r=reader(source)
    if '/Perms' in r.root_object or inspection(source):
        raise ValueError('Нельзя добавить штамп в PDF, защищённый прежней подписью.')
    w=incremental_writer(r)
    original_pages=len(w.pages)
    if not original_pages:
        raise ValueError('PDF не содержит страниц.')
    extras=reader(pages).pages
    if not len(extras):
        raise ValueError('Штамп не содержит страниц.')
    for page in extras: w.add_page(page)
    buf=io.BytesIO();w.write(buf);result=buf.getvalue()
    # The detached signature covers the complete, final stamped document.
    if not result.startswith(source) or len(reader(result).pages)!=original_pages+len(extras):
        raise ValueError('Не удалось безопасно добавить штамп в PDF.')
    return result

def sign_one(source,directory,mode,signer,*,output_name=None,on_input=None,stamp=None):
    if mode not in ('embedded','detached'): raise ValueError('Неизвестный режим.')
    source=Path(source)
    if source.suffix.lower()!='.pdf': raise ValueError('Выберите PDF.')
    dest=Path(directory)/(output_name or (source.stem+'_signed.pdf' if mode=='embedded' else source.name+'.sig'))
    if dest.exists() or dest.is_symlink(): raise FileExistsError('Файл результата уже существует: '+dest.name)
    with source.open('rb') as f: data=f.read(LIMIT+1)
    if len(data)>LIMIT: raise ValueError('PDF больше 10 МБ.')
    if on_input: on_input(data)
    if mode=='detached':
        if not data.startswith(b'%PDF-'): raise ValueError('Файл не является PDF.')
        pages=stamp() if stamp else None
        if pages is not None: data=stamp_unsigned_detached(data,pages)
        result=signer(data)
    else:
        draft=prepare(data,stamp_pages=stamp() if stamp else None)
        payload=draft.payload(); cms=signer(payload)
        result=draft.finish(cms)
        if extract(result,draft.name)!=(payload,cms):
            raise ValueError('Встроенная подпись не прошла проверку целостности.')
        before=inspection(data)
        after=inspection(result)
        same=lambda x:{(i.name,i.payload,i.cms) for i in x if not i.error}
        if (any(i.error for i in after) or len(after)!=len(before)+1
                or not same(before).issubset(same(after))):
            raise ValueError('Не удалось подтвердить сохранение прежних подписей.')
    publish(dest,result)
    return dest

def detached_filename(original, signatory, used=()):
    import unicodedata
    forbidden=set('<>:"/\\|?*')
    def clean(value):
        return ''.join('_' if c in forbidden or unicodedata.category(c).startswith('C') else c
                       for c in str(value)).strip(' .')
    signatory=clean(signatory)
    if not signatory: raise ValueError('Не удалось определить имя подписанта для файла SIG.')
    original=clean(original)
    used={name.casefold() for name in used}
    base=signatory+'_'+original
    counter=1
    while True:
        tail='.sig' if counter==1 else f'_{counter}.sig'
        chars=list(base)
        while len((''.join(chars)+tail).encode('utf-16-le'))>480:
            chars.pop()
        candidate=''.join(chars).rstrip(' .')+tail
        if candidate.casefold() not in used: return candidate
        counter+=1


def sign_into_folder(source, output, mode, signer, *, folder_name=None, companions=(), stamp=None, signer_name=None):
    source=Path(source); output=Path(output)
    if not source.stem or source.stem in ('.','..') or source.stem.endswith((' ','.')):
        raise ValueError('Из имени PDF нельзя безопасно создать папку.')
    dest=output/(folder_name or source.stem)
    if dest.exists() or dest.is_symlink():
        raise FileExistsError('Папка результата уже существует: '+dest.name)
    from batchfolders import redirected
    previous=[]
    for p in companions:
        if p.parent!=source.parent or redirected(p):
            raise ValueError('Файл прежней подписи не находится рядом с исходным PDF.')
        previous.append((p.name,bounded_read(p,2*1024*1024)))
    stage=Path(tempfile.mkdtemp(prefix='.pdf-ukep-',dir=output))
    snapshot=None; embedded_pages=None; preview=None; committed=False
    def sign_snapshot(data):
        nonlocal snapshot
        if mode=='detached': snapshot=data
        return signer(data)
    try:
        # sign_one reads the source once. Save that exact snapshot when the old SIGs
        # need the original, rather than reading the original again at publication.
        def keep_original(data):
            nonlocal snapshot, embedded_pages, preview
            if stamp: embedded_pages,preview=stamp(data,[b for _,b in previous])
            if previous and embedded_pages is not None:
                raise ValueError('Нельзя добавить штамп в PDF, у которого уже есть отдельная подпись.')
            if previous or mode=='detached': snapshot=data
        sig_name=None
        if mode=='detached' and signer_name is not None:
            sig_name=detached_filename(source.name,signer_name,[name for name,_ in previous])
        elif mode=='detached' and previous:
            existing={name.casefold() for name,_ in previous}
            sig_name=source.name+'.sig'
            counter=1
            while sig_name.casefold() in existing:
                suffix='.new' if counter==1 else f'.new-{counter}'
                sig_name=source.name+suffix+'.sig';counter+=1
        sign_one(source,stage,mode,sign_snapshot,output_name=sig_name,on_input=keep_original,stamp=lambda:embedded_pages)
        if snapshot is not None: publish(stage/source.name,snapshot)
        if preview is not None: publish(stage/(source.stem+"_сведения_о_подписях.pdf"),preview)
        for name,data in previous: publish(stage/name,data)
        rename_noreplace(stage,dest); committed=True
        return dest
    finally:
        if not committed:
            for f in stage.iterdir(): f.unlink()
            stage.rmdir()


@dataclass(frozen=True)
class Inspection:
    name: str
    whole: bool
    payload: bytes=b''
    cms: bytes=b''
    error: str=''

def der_length(raw):
    def invalid(): return ValueError('Неверный контейнер CMS.')
    if len(raw)<2 or raw[0]!=0x30: raise invalid()
    n=raw[1]
    if n<128: total=2+n
    elif 128<n<=132 and len(raw)>=2+n-128:
        total=2+n-128+int.from_bytes(raw[2:2+n-128],'big')
    elif n==128:
        pos=2; depth=1
        while depth:
            if pos+2>len(raw): raise invalid()
            tag=raw[pos]; pos+=1
            if tag==0:
                if raw[pos]!=0: raise invalid()
                pos+=1; depth-=1; continue
            if tag&31==31:
                for _ in range(8):
                    if pos>=len(raw): raise invalid()
                    octet=raw[pos]; pos+=1
                    if not octet&128: break
                else: raise invalid()
            if pos>=len(raw): raise invalid()
            size=raw[pos]; pos+=1
            if size==128:
                if not tag&32 or depth>=32: raise invalid()
                depth+=1; continue
            if size>128:
                count=size-128
                if count>4 or pos+count>len(raw): raise invalid()
                size=int.from_bytes(raw[pos:pos+count],'big'); pos+=count
            pos+=size
            if pos>len(raw): raise invalid()
        total=pos
    else: raise invalid()
    if total>len(raw): raise ValueError('Контейнер CMS неполный.')
    return total


def normalize_sig(data):
    import base64,binascii
    if not data.startswith(b'\x30'):
        try: data=base64.b64decode(b''.join(data.split()),validate=True)
        except (ValueError,binascii.Error) as ex: raise ValueError('Не распознан файл SIG.') from ex
    if der_length(data)!=len(data): raise ValueError('Лишние данные в файле SIG.')
    return data

def inspection(data):
    r=reader(data)
    findings=[]
    for name,f in (r.get_fields() or {}).items():
        if f.get('/FT')!='/Sig' or not f.get('/V'): continue
        try:
            sig=f['/V']
            if sig.get('/SubFilter') not in ('/adbe.pkcs7.detached','/ETSI.CAdES.detached'):
                raise ValueError('Этот формат встроенной подписи не поддерживается.')
            br=sig['/ByteRange']
            if len(br)!=4 or not all(isinstance(x,NumberObject) for x in br):
                raise ValueError('Ошибочные границы подписи.')
            a,b,c,d=map(int,br); stop=c+d
            if a!=0 or not (0<b<c<stop<=len(data)):
                raise ValueError('Ошибочные границы подписи.')
            slot=data[b:c]
            if not re.fullmatch(rb'<[0-9a-fA-F\x00\x09\x0a\x0c\x0d\x20]+>',slot):
                raise ValueError('Неподписанная область не является контейнером подписи.')
            hexdigits=re.sub(rb'[\x00\x09\x0a\x0c\x0d\x20]',b'',slot[1:-1])
            raw=bytes.fromhex(hexdigits.decode('ascii'))
            contents=sig['/Contents']
            original=contents.original_bytes if hasattr(contents,'original_bytes') else bytes(contents)
            if raw!=original:
                raise ValueError('Контейнер не совпадает с полем подписи.')
            total=der_length(raw)
            if any(raw[total:]): raise ValueError('Неверное заполнение контейнера.')
            if not data[:stop].rstrip().endswith(b'%%EOF'):
                raise ValueError('Подпись не заканчивается на границе редакции PDF.')
            findings.append(Inspection(name,stop==len(data),data[:b]+data[c:stop],raw[:total]))
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError) as ex:
            reason=str(ex) if isinstance(ex,ValueError) else 'Повреждено поле подписи.'
            findings.append(Inspection(name,False,error=reason))
    return findings


class SigningRestricted(ValueError): pass

def bounded_read(path,limit=LIMIT):
    with Path(path).open('rb') as f: data=f.read(limit+1)
    if len(data)>limit: raise ValueError('Файл превышает допустимый размер.')
    return data

def hold_copy(source,output,*,parents=(),hold_name='Требуют решения',companions=()):
    source=Path(source)
    from batchfolders import ensure_branch,redirected
    held=ensure_branch(output,(hold_name,*parents))
    held.mkdir(exist_ok=True)
    if held.is_symlink() or (hasattr(held,'is_junction') and held.is_junction()):
        raise ValueError('Папка для отложенных файлов не должна быть ссылкой.')
    dest=held/source.name
    data=bounded_read(source)
    def preserve(target,payload,limit):
        if target.exists() and not redirected(target) and bounded_read(target,limit)==payload: return
        publish(target,payload)
    preserve(dest,data,LIMIT)
    for p in companions:
        if p.parent!=source.parent or redirected(p): raise ValueError('Подпись не находится рядом с исходным PDF.')
        preserve(held/p.name,bounded_read(p,2*1024*1024),2*1024*1024)
    return dest

def unsigned_copy(data):
    r=reader(data)
    w=PdfWriter(clone_from=r,strict=True)
    root=w.root_object
    root.pop('/Perms',None)
    def is_sig(ref):
        seen=set()
        for _ in range(64):
            obj=ref.get_object()
            key=id(obj)
            if key in seen: raise ValueError('Цикл в полях PDF.')
            seen.add(key)
            typ=obj.get('/FT')
            if typ is not None: return typ=='/Sig'
            ref=obj.get('/Parent')
            if ref is None: return False
        raise ValueError('Слишком глубокая структура полей PDF.')
    def strip_fields(refs,depth=0):
        if depth>64: raise ValueError('Слишком глубокая структура полей PDF.')
        kept=ArrayObject()
        for ref in refs:
            if is_sig(ref): continue
            field=ref.get_object()
            if '/Kids' in field: field[N('/Kids')]=strip_fields(field['/Kids'],depth+1)
            kept.append(ref)
        return kept
    if '/AcroForm' in root:
        form=root['/AcroForm']
        if '/XFA' in form: raise ValueError('Формы XFA нельзя безопасно преобразовать.')
        if '/Fields' in form: form[N('/Fields')]=strip_fields(form['/Fields'])
        form.pop('/SigFlags',None)
        if '/CO' in form:
            form[N('/CO')]=ArrayObject([ref for ref in form['/CO'] if not is_sig(ref)])
    for page in w.pages:
        if '/Annots' in page:
            page[N('/Annots')]=ArrayObject([ref for ref in page['/Annots'] if not (
                ref.get_object().get('/Subtype')=='/Widget' and is_sig(ref))])
    w.compress_identical_objects(remove_duplicates=False,remove_unreferenced=True)
    out=io.BytesIO();w.write(out);result=out.getvalue()
    final=reader(result)
    if '/Perms' in final.root_object or any(f.get('/FT')=='/Sig' for f in (final.get_fields() or {}).values()) or len(final.pages)!=len(r.pages):
        raise ValueError('Не удалось создать отдельную копию без прежних подписей.')
    return result

def sign_replacement(held,output,signer):
    held=Path(held)
    with tempfile.TemporaryDirectory(prefix='pdf-ukep-unsigned-') as d:
        src=Path(d)/(held.stem+'_только_новая_УКЭП.pdf')
        src.write_bytes(unsigned_copy(bounded_read(held)))
        return sign_into_folder(src,output,'embedded',signer)
