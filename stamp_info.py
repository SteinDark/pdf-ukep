from dataclasses import dataclass
import unicodedata
from pdfsign import inspection, normalize_sig

@dataclass(frozen=True)
class SignerLabel:
    name: str
    kind: str
    thumb: str=''
    serial: str=''
    valid_from: str=''
    valid_to: str=''
    has_timestamp: bool=False

def clean_name(value):
    chars=(c if not unicodedata.category(c).startswith('C') else ' ' for c in value)
    return ' '.join(''.join(chars).split())[:200]

def collect_previous(source,sidecars,describe):
    records=[];seen=set();failed=0
    def add(payload,cms,kind):
        nonlocal failed
        try:
            identities=describe(payload,cms)
            if not identities: raise ValueError('no signer')
            for item in identities:
                name=clean_name(item.get('name') or '')
                thumb=item.get('thumb') or ''
                if not name: raise ValueError('no signer name')
                key=(kind,thumb or name.casefold())
                if key not in seen:
                    records.append(SignerLabel(name,kind,thumb,item.get('serial',''),item.get('valid_from',''),
                                               item.get('valid_to',''),bool(item.get('has_timestamp'))))
                    seen.add(key)
        except (RuntimeError,ValueError,KeyError):
            failed+=1
    for field in inspection(source):
        if field.error:
            failed+=1
        else:
            add(field.payload,field.cms,'embedded')
    for sig in sidecars:
        try: cms=normalize_sig(sig)
        except ValueError:
            failed+=1
            continue
        add(source,cms,'detached')
    return records,failed
