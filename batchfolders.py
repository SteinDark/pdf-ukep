import os, re, stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

@dataclass(frozen=True)
class BatchItem:
    source: Path
    parents: tuple
    folder: str
    companions: tuple=()
    candidates: tuple=()

def redirected(path):
    s=path.lstat()
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0))

def plan_batch(source,output):
    source=Path(source).resolve(strict=True)
    output=Path(output).resolve(strict=True)
    if source==output:
        raise ValueError('Для результатов выберите другую папку, чтобы не подписывать готовые копии повторно.')
    plan=[]; reserved_root=set()
    def fail(exc): raise exc
    for raw,dirs,files in os.walk(source,topdown=True,onerror=fail,followlinks=False):
        here=Path(raw); parents=here.relative_to(source).parts
        dirs[:]=sorted((d for d in dirs if here/d!=output and not redirected(here/d)),key=str.casefold)
        occupied={d.casefold() for d in dirs}
        sigs={name.casefold():here/name for name in sorted(files,key=str.casefold)
              if is_sidecar(name) and not redirected(here/name) and (here/name).is_file()}
        pdfs=[here/name for name in sorted(files,key=str.casefold)
              if Path(name).suffix.lower()=='.pdf' and not redirected(here/name) and (here/name).is_file()]
        unassigned=tuple(v for k,v in sigs.items() if not any(named_sidecar(p,k) for p in pdfs))
        for p in pdfs:
            folder=p.stem
            counter=0
            while folder.casefold() in occupied:
                counter+=1
                folder=p.stem+(' (PDF)' if counter==1 else f' (PDF {counter})')
            occupied.add(folder.casefold())
            companions=tuple(v for k,v in sigs.items() if named_sidecar(p,k))
            candidates=unassigned
            plan.append(BatchItem(p,parents,folder,companions,candidates))
        if not parents: reserved_root=occupied
    base='Требуют решения'; hold=base; i=2
    while hold.casefold() in reserved_root:
        hold=f'{base} ({i})'; i+=1
    return plan,hold

def create_batch_root(out: Path, started_at: datetime) -> Path:
    """Create a fresh batch directory using the supplied local date and time."""
    path = Path(out)
    if '..' in path.parts:
        raise ValueError('Invalid results directory.')
    path = path.absolute()

    def identity(entry):
        state = entry.lstat()
        is_reparse = getattr(state, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
        if not stat.S_ISDIR(state.st_mode) or is_reparse:
            raise ValueError('Results must use an existing directory without links.')
        return state.st_dev, state.st_ino

    # Check the destination before walking into any of its descendants.
    for parent in reversed(path.parents):
        identity(parent)
    out_identity = identity(path)
    name = started_at.strftime('%Y-%m-%d_%H-%M-%S')
    for n in range(1, 10001):
        candidate = path / (name if n == 1 else f'{name} ({n})')
        if identity(path) != out_identity:
            raise ValueError('Results directory changed while starting the batch.')
        try:
            candidate.mkdir()
        except FileExistsError:
            continue
        if identity(path) != out_identity:
            raise ValueError('Results directory changed while starting the batch.')
        identity(candidate)
        return candidate
    raise FileExistsError('Could not reserve a unique batch directory.')


def ensure_branch(root,parents):
    current=Path(root)
    for part in parents:
        if not part or part in ('.','..') or Path(part).name!=part: raise ValueError('Некорректный путь подпапки.')
        current=current/part
        current.mkdir(exist_ok=True)
        if redirected(current) or not current.is_dir():
            raise ValueError('Папка результатов не должна быть ссылкой: '+str(current))
    return current


SIG_TAIL=r'\.(?:sig|sgn|p7s)(?:\.[0-9]+| \([0-9]+\))?'

def is_sidecar(name):
    return bool(re.search(SIG_TAIL+r'$',name.casefold()))

def named_sidecar(path,name):
    bases=(path.name.casefold(),path.stem.casefold())
    return any(re.fullmatch(re.escape(base)+r'(?:\.new(?:-[0-9]+)?)?'+SIG_TAIL,name) for base in bases)

def resolve_companions(item,match):
    from pdfsign import bounded_read
    if not item.candidates: return item.companions
    pdf=bounded_read(item.source)
    found=list(item.companions)
    for p in item.candidates:
        try:
            if not redirected(p) and match(pdf,bounded_read(p,2*1024*1024)): found.append(p)
        except (OSError,ValueError):
            pass
    return tuple(found)
