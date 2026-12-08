"""محرّك مراجعة دفاعي محلي من SMART TIME."""

import base64

import binascii

import json

import re

def _unique(pairs):
    result = {}
    for key, val in pairs:
        if key in result:
            raise ValueError("JSON يحوي حقلاً مكرراً.")
        result[key] = val
    return result

def _object(value, name):
    if not isinstance(value, dict):
        raise ValueError(f"الحقل {name} يجب أن يكون كائناً.")
    return value

def _doc(text):
    return _object(json.loads(text, object_pairs_hook=_unique), "الجذر")

def _f(severity, message, fix=None):
    result = {"severity": severity, "message": message}
    if fix is not None:
        result["fix"] = fix
    return result

def _checksums(text):
    data = _doc(text)
    expected = _object(data.get("expected"), "expected")
    observed = _object(data.get("observed"), "observed")
    for group in (expected, observed):
        for h in group.values():
            if not isinstance(h, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", h):
                raise ValueError("كل بصمة يجب أن تكون SHA-256 بطول 64 محرفاً ست عشرياً.")
    missing = expected.keys() - observed.keys()
    unexpected = observed.keys() - expected.keys()
    mismatch = {name for name in expected.keys() & observed.keys() if expected[name].lower() != observed[name].lower()}
    findings = []
    if missing:
        findings.append(_f("medium", f"عدد البصمات المتوقعة غير المرصودة: {len(missing)}."))
    if unexpected:
        findings.append(_f("medium", f"عدد البصمات المرصودة خارج القائمة: {len(unexpected)}."))
    if mismatch:
        findings.append(_f("high", f"عدد البصمات غير المطابقة: {len(mismatch)}.", "تحقق من مصدر الملف والقائمة المتوقعة ولا تعتمد الإصدار قبل المراجعة."))
    return findings, {"matches": len(expected) - len(missing) - len(mismatch), "missing": len(missing),
                      "unexpected": len(unexpected), "mismatched": len(mismatch),
                      "limitation": "القيم قدمها المستخدم؛ لم تُقرأ الملفات ولم يتم التحقق من توقيع القائمة."}

def audit(text: str) -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("المدخل فارغ أو ليس نصاً.")
    findings, details = _checksums(text)
    return {"summary": 'مقارنة قوائم SHA-256' + f": {len(findings)} ملاحظة ضمن القواعد المدعومة.", "findings": findings, "details": details}
