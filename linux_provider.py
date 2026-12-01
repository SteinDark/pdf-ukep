"""Native Linux CryptoPro adapter. Never stores or passes passwords/PINs."""
import base64
from datetime import datetime, timezone
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

GOST_KEYS = {"1.2.643.7.1.1.1.1", "1.2.643.7.1.1.1.2"}


def path_to(name):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), "")
    if arch and name in ("cryptcp", "certmgr"):
        candidate = Path("/opt/cprocsp/bin") / arch / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise RuntimeError("Не найдена утилита КриптоПро: " + name + ". Установите КриптоПро CSP, cryptcp и ЭЦП Runtime.")


def run_tool(name, args):
    env = dict(os.environ)
    env.update(LANG="C.UTF-8", LC_ALL="C.UTF-8")
    if getattr(sys, "frozen", False):
        original = env.pop("LD_LIBRARY_PATH_ORIG", "")
        env.pop("LD_LIBRARY_PATH", None)
        if original:
            env["LD_LIBRARY_PATH"] = original
    try:
        result = subprocess.run([path_to(name), *args], env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=600, check=False)
    except subprocess.TimeoutExpired:
        raise RuntimeError("КриптоПро не ответил за 10 минут.") from None
    except OSError:
        raise RuntimeError("Не удалось запустить утилиту КриптоПро: " + name) from None
    output = result.stdout.decode("utf-8", errors="replace")
    codes = re.findall(r"\[ErrorCode:\s*(0x[0-9a-fA-F]{8})\]", output, flags=re.I)
    code = codes[-1] if codes else str(result.returncode)
    ok = result.returncode == 0 and all(int(x, 16) == 0 for x in codes)
    return ok, code, output


def thumbprint(text):
    value = re.sub(r"\s+", "", text.removeprefix("0x")).upper()
    if not re.fullmatch(r"[A-F0-9]{40}", value):
        raise ValueError("Некорректный отпечаток сертификата.")
    return value


def name_fields(text):
    match = re.search(r'(?:^|,\s*)CN\s*=\s*("(?:[^"]|"")*"|(?:\\.|[^,])*)', text, re.I)
    return match[1].strip().strip('"').replace('""', '"') if match else text


def parse_personal(text, now=None):
    now = now or datetime.now(timezone.utc)
    items = {}
    for record in re.split(r"^\s*\d+-{4,}\s*$", text, flags=re.M)[1:]:
        data = {k.strip().lower(): v.strip() for k, v in
                re.findall(r"^\s*([\w][^:\r\n]+?)\s*:\s*([^\r\n]*)", record, re.M)}
        if data.get("privatekey link", "").lower() not in ("yes", "да"):
            continue
        algorithm = data.get("publickey algorithm", "").upper()
        if not ((("GOST" in algorithm or "ГОСТ" in algorithm) and "2012" in algorithm) or
                any(x in algorithm for x in GOST_KEYS)):
            continue
        try:
            thumb = thumbprint(data.get("sha1 thumbprint") or data["sha1 hash"])
            start, end = [datetime.strptime(data[k], "%d/%m/%Y %H:%M:%S UTC").replace(tzinfo=timezone.utc)
                          for k in ("not valid before", "not valid after")]
        except (KeyError, ValueError):
            continue
        subject = data.get("subject", "")
        if subject and start <= now <= end:
            items[thumb] = {"subject": name_fields(subject), "issuer": name_fields(data.get("issuer", "")),
                            "thumb": thumb, "serial": data.get("serial", "").removeprefix("0x").upper(),
                            "valid_from": start.strftime("%d.%m.%Y"), "until": end.strftime("%d.%m.%Y")}
    return list(items.values())


def cms_signers(blob):
    from asn1crypto import cms
    try:
        packet = cms.ContentInfo.load(blob, strict=True)
        if packet["content_type"].native != "signed_data":
            raise ValueError()
        signed = packet["content"]
        if signed["encap_content_info"]["content"].native is not None:
            raise ValueError()
        certs = [x.chosen for x in signed["certificates"] if x.name == "certificate"]
        result = []
        for info in signed["signer_infos"]:
            sid = info["sid"]
            if sid.name == "issuer_and_serial_number":
                ref = sid.chosen
                candidates = [c for c in certs if c.serial_number == ref["serial_number"].native
                              and c.issuer == ref["issuer"]]
            elif sid.name == "subject_key_identifier":
                candidates = [c for c in certs if c.key_identifier == sid.chosen.native]
            else:
                raise ValueError()
            unique = {c.sha1: c for c in candidates}
            if len(unique) != 1:
                raise ValueError()
            cert = next(iter(unique.values()))
            name = cert.subject.native.get("common_name") or cert.subject.human_friendly
            if not isinstance(name, str):
                name = cert.subject.human_friendly
            validity = cert["tbs_certificate"]["validity"]
            result.append({"thumb": cert.sha1.hex().upper(), "subject": name, "name": name,
                           "serial": f"{cert.serial_number:X}",
                           "valid_from": validity["not_before"].native.strftime("%d.%m.%Y"),
                           "valid_to": validity["not_after"].native.strftime("%d.%m.%Y"),
                           "has_timestamp": any(a["type"].dotted == "1.2.840.113549.1.9.16.2.14"
                                                for a in info["unsigned_attrs"])})
        if not result or len(result) > 32:
            raise ValueError()
        return result
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        raise RuntimeError("Не удалось однозначно определить подписанта в отсоединённой подписи.") from None



# CryptoPro cryptcp 5.0 R2/R3 documents -errchain -nonet: cached URLs only,
# with the full validity/revocation policy unchanged. Never retry a revoked
# certificate, invalid signature, unknown error, or genuine key/PIN failure.
_CACHE_ERRORS = {0x80092012, 0x80092013, 0x800B0109, 0x800B010A, 0x800B010E}
_CACHE_CHAIN_MASK = 0x00000020 | 0x00000040 | 0x00010000 | 0x00020000 | 0x01000000
_CHAIN_STATUS = re.compile(
    r"(?:chain status|\u0441\u0442\u0430\u0442\u0443\u0441 \u0446\u0435\u043f\u043e\u0447\u043a\u0438)\s*[:=]?\s*(?:0x)?([a-f0-9]{1,8})(?![a-f0-9])", re.I
)
_UNSUPPORTED_NONET = re.compile(
    r"^(?:error:\s*)?(?:unknown|unrecognized|invalid|unsupported)\s+(?:option|parameter|switch)\s*[:=]?\s*['\"]?-nonet['\"]?\.?\s*$",
    re.I | re.M,
)


def retry_online(code, output):
    statuses = [int(v, 16) for v in _CHAIN_STATUS.findall(output)]
    if any(status & ~_CACHE_CHAIN_MASK for status in statuses):
        return False
    parsed = int(code, 16) if re.fullmatch(r"0x[a-fA-F0-9]{8}", code) else None
    if parsed in _CACHE_ERRORS:
        return True
    # Some cryptcp versions report a generic failure with the actual bitmask
    # in the diagnostic above the final exit code.
    generic = code in ("1", "2", "0x00000001", "0x00000002", "0x20000133")
    return generic and (any(statuses) or bool(_UNSUPPORTED_NONET.search(output)))


def run_full_policy(args, *, reset_output=None):
    # options are separate argv entries; args include the operation and
    # input/output paths, never user-controlled command-line options.
    i = args.index("-errchain")
    ok, code, output = run_tool("cryptcp", [*args[:i+1], "-nonet", *args[i+1:]])
    if ok or not retry_online(code, output):
        return ok, code, "local"
    if reset_output is not None:
        reset_output.unlink(missing_ok=True)
    ok, code, _ = run_tool("cryptcp", args)
    return ok, code, "local_then_cryptopro"


def inspect(operation, payload, cms, *, expected_thumb=None):
    items = cms_signers(cms)
    if operation == "verify_new":
        if len(items) != 1 or items[0]["thumb"] != thumbprint(expected_thumb):
            raise RuntimeError("Созданная подпись не соответствует выбранному сертификату.")
    with tempfile.TemporaryDirectory(prefix="pdf-ukep-csp-") as work:
        source = Path(work) / "payload"
        signature = Path(work) / "signature.sgn"
        source.write_bytes(payload)
        signature.write_bytes(cms)
        def check(policy):
            for signer in items:
                ok, code, _ = run_tool("cryptcp", ["-verify", "-detached", "-thumbprint",
                                                   signer["thumb"], policy, str(source), str(signature)])
                if not ok:
                    return False, code
            return True, ""
        if operation != "verify_new":
            matched, code = check("-nochain")
            if operation in ("match", "describe"):
                return {"ok": True, "matched": matched, "items": items if matched else []}
            if not matched:
                raise RuntimeError("Подпись не совпадает с данными или не читается КриптоПро: " + code)
        route = "local"
        for signer in items:
            trusted, code, step = run_full_policy(
                ["-verify", "-detached", "-thumbprint", signer["thumb"], "-errchain", str(source), str(signature)]
            )
            if step != "local":
                route = step
            if not trusted:
                return {"ok": True, "trusted": False, "items": items, "code": code, "trust_route": route}
        return {"ok": True, "trusted": True, "items": items, "code": "", "trust_route": route}


def uncoded(value):
    return base64.b64decode(value, validate=True)


def provider(operation, **args):
    if operation == "probe":
        path_to("cryptcp")
        path_to("certmgr")
        return {"ok": True}
    if operation == "list":
        ok, code, output = run_tool("certmgr", ["-list", "-store", "uMy"])
        if not ok and code.lower() != "0x8010002c":
            raise RuntimeError("Не удалось открыть хранилище КриптоПро: " + code)
        return {"ok": True, "items": parse_personal(output)}
    if operation in ("match", "describe", "verify", "verify_new"):
        return inspect(operation, uncoded(args["data"]), uncoded(args["cms"]),
                       expected_thumb=args.get("expected_thumb"))
    raise ValueError("Неизвестная операция КриптоПро.")


def sign(thumb, payload):
    from pdfsign import normalize_sig
    with tempfile.TemporaryDirectory(prefix="pdf-ukep-csp-") as work:
        source = Path(work) / "payload"
        signature = Path(work) / "signature.sgn"
        source.write_bytes(payload)
        ok, code, _ = run_full_policy(
            ["-sign", "-detached", "-thumbprint", thumbprint(thumb),
             "-errchain", "-cadesbes", "-der", str(source), str(signature)],
            reset_output=signature,
        )
        if not ok or not signature.is_file() or signature.stat().st_size > 2 * 1024 * 1024:
            raise RuntimeError("КриптоПро не создал подпись: " + code)
        return normalize_sig(signature.read_bytes())

