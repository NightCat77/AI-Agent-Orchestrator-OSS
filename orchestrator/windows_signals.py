"""Trusted Windows snapshot signals; the model can only select their IDs.

Rules classify evidence consistency, collection coverage and explicit project
thresholds. They never certify Windows health, software safety or user activity.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re


class WindowsSignalError(ValueError):
    pass


NO_ACTION = "Действий не требуется."
POLICIES = {
    "OS1": {"version": 1, "kind": "evidence_consistency",
            "rule": "All four nonempty Host OS identity fields match independent verification."},
    "MEM1": {"version": 1, "kind": "project_heuristic", "attention_at_percent": 85,
             "rule": "Reported memory_load_percent >= 85 means attention for this snapshot only; otherwise normal. Not a Windows health or application-capacity guarantee."},
    "DISK1": {"version": 1, "kind": "project_heuristic", "attention_below_free_percent": 10,
              "rule": "Exact free_bytes / total_bytes * 100 < 10 means attention; otherwise normal. Classifies capacity only, not disk or system health."},
    "COV1": {"version": 1, "kind": "collection_coverage",
             "rule": "Normal only if partial=false, errors=0, collected=total=returned item count, truncated=false, next_offset=null, reported_total_count_changed_during_read=false. Otherwise attention is a collection limitation, not a device diagnosis."},
}


def canonical_recommendation(value: str) -> str:
    text = " ".join(value.split())
    if text.casefold().rstrip(".").strip() == "действий не требуется":
        return NO_ACTION
    return text


def _integer(value, label, maximum=2**64 - 1):
    if type(value) is not int or not 0 <= value <= maximum:
        raise WindowsSignalError("Invalid signal evidence integer: " + label)
    return value


def _ratio(numerator: int, denominator: int, formula: str) -> dict:
    """Exact rational derivation plus explicit one-decimal half-up rendering."""
    if denominator <= 0:
        raise WindowsSignalError("Signal derivation has no positive denominator")
    quotient, remainder = divmod(numerator * 10, denominator)
    rounded = quotient + (2 * remainder >= denominator)
    return {"formula": formula, "numerator": numerator, "denominator": denominator,
            "display": f"{rounded // 10}.{rounded % 10}", "rounding": "one decimal, half up"}


def build_windows_signals(inventory: dict) -> dict:
    """Build only supported candidates; reject malformed required source data."""
    signals = []

    def add(signal_id, category, assessment, observation, recommendation, sources, rule_id, derivations=None):
        if not 20 <= len(observation) <= 260 or not 10 <= len(recommendation) <= 220:
            raise WindowsSignalError("Deterministic signal text exceeds finding bounds")
        signals.append({"signal_id": signal_id, "category": category, "assessment": assessment,
                        "observation": observation, "recommendation": canonical_recommendation(recommendation),
                        "evidence_ids": list(sources),
                        "basis": {"rule_id": rule_id, "rule_version": POLICIES[rule_id]["version"],
                                  "sources": copy.deepcopy(sources), "derivations": derivations or {}}})

    verification = inventory["independent_os_verification"]
    fields = ("caption", "version", "build_number", "os_architecture")
    actual = {}
    for key in fields:
        host = verification.get("host", {}).get(key)
        independent = verification.get("independent", {}).get(key)
        if not isinstance(host, str) or not host.strip() or not isinstance(independent, str) or not independent.strip():
            raise WindowsSignalError("OS signal requires four nonempty independent identity fields")
        actual[key] = " ".join(host.casefold().split()) == " ".join(independent.casefold().split())
        if verification.get("comparisons", {}).get(key) is not actual[key]:
            raise WindowsSignalError("OS comparison contradicts source values")
    matches = all(actual.values())
    if verification.get("passed") is not matches:
        raise WindowsSignalError("OS verification status contradicts comparisons")
    add("os:identity", "system", "normal" if matches else "attention",
        "Host и независимая проверка совпали по caption, version, build_number и os_architecture. Противоречий в идентификации Windows между источниками не найдено; актуальность версии этим не проверялась."
        if matches else
        "Host и независимая проверка расходятся в идентификации Windows. По правилу OS1 сведения OS противоречивы; выводы о версии по этому снимку требуют сверки.",
        NO_ACTION if matches else "Повторите read-only сверку OS и сравните расходящиеся поля двух источников.",
        {"os:verification": {key: verification[key] for key in ("host", "independent", "comparisons", "passed")}}, "OS1")

    memory = inventory["system_info"]
    load = _integer(memory.get("memory_load_percent"), "memory_load_percent", 100)
    total = _integer(memory.get("physical_memory_bytes"), "physical_memory_bytes")
    available = _integer(memory.get("available_physical_memory_bytes"), "available_physical_memory_bytes")
    if not total or available > total:
        raise WindowsSignalError("Inconsistent physical memory capacities")
    derivations = {
        "available_gib": _ratio(available, 2**30, "available_physical_memory_bytes / 2**30"),
        "total_gib": _ratio(total, 2**30, "physical_memory_bytes / 2**30"),
    }
    threshold = POLICIES["MEM1"]["attention_at_percent"]
    attention = load >= threshold
    relation = "достигнут" if attention else "не достигнут"
    add("memory:snapshot", "system", "attention" if attention else "normal",
        f"В снимке занято {load}% памяти, доступно {derivations['available_gib']['display']} из {derivations['total_gib']['display']} ГиБ. "
        f"По политике проекта MEM1 порог внимания {threshold}% {relation}. Это оценка снимка, не достаточности памяти для приложений.",
        "Сравните загрузку памяти с повторным read-only снимком при обычной нагрузке; проверьте, сохраняется ли превышение порога."
        if attention else NO_ACTION,
        {"system:summary": {key: memory[key] for key in ("memory_load_percent", "physical_memory_bytes", "available_physical_memory_bytes")}}, "MEM1", derivations)

    for disk in inventory["disk_summary"].get("items", []):
        if disk.get("accessible") is not True:
            continue
        root = disk.get("root")
        if not isinstance(root, str) or not re.fullmatch(r"[A-Za-z]:\\", root):
            raise WindowsSignalError("Disk signal requires an unambiguous drive root")
        total = _integer(disk.get("total_bytes"), "disk.total_bytes")
        free = _integer(disk.get("free_bytes"), "disk.free_bytes")
        if not total or free > total:
            raise WindowsSignalError("Inconsistent disk capacities")
        derivations = {
            "free_percent": _ratio(free * 100, total, "free_bytes * 100 / total_bytes"),
            "free_gib": _ratio(free, 2**30, "free_bytes / 2**30"),
            "total_gib": _ratio(total, 2**30, "total_bytes / 2**30"),
        }
        threshold = POLICIES["DISK1"]["attention_below_free_percent"]
        attention = free * 100 < total * threshold
        relation = "ниже" if attention else "не ниже"
        add(disk["evidence_id"] + ":capacity", "disk", "attention" if attention else "normal",
            f"Диск {root}: свободно {derivations['free_percent']['display']}% ({derivations['free_gib']['display']} из {derivations['total_gib']['display']} ГиБ). "
            f"До округления это {relation} порога внимания {threshold}% по политике проекта DISK1. Оценка касается только ёмкости, не состояния диска.",
            "Просмотрите использование диска и план освобождения места; не удаляйте файлы без отдельного решения."
            if attention else NO_ACTION,
            {disk["evidence_id"]: {key: disk[key] for key in ("root", "accessible", "total_bytes", "free_bytes")}}, "DISK1", derivations)

    for key, category, evidence_id, label, limit in (
        ("processes", "processes", "processes:summary", "процессов", "активность пользователя"),
        ("services", "services", "services:summary", "служб", "правильность настроек служб"),
        ("startup_items", "startup", "startup:summary", "элементов автозагрузки", "происхождение и безопасность автозапуска"),
        ("installed_apps", "applications", "apps:summary", "приложений", "безопасность и совместимость ПО"),
    ):
        source = inventory[key]
        counts = {field: _integer(source.get(field), key + "." + field, 2**31 - 1)
                  for field in ("total_count", "collected_count", "error_count", "returned_items_count")}
        flags = {field: source.get(field) for field in ("partial", "truncated", "reported_total_count_changed_during_read")}
        if any(type(value) is not bool for value in flags.values()) or "next_offset" not in source:
            raise WindowsSignalError("Collection coverage flags are missing or invalid")
        if source["next_offset"] is not None:
            _integer(source["next_offset"], "next_offset", 2**31 - 1)
        complete = (not any(flags.values()) and source["next_offset"] is None
                    and counts["error_count"] == 0
                    and counts["collected_count"] == counts["total_count"] == counts["returned_items_count"])
        if flags["partial"]:
            reason = "есть флаг неполноты"
        elif counts["error_count"]:
            reason = "есть ошибки сбора"
        elif counts["collected_count"] != counts["total_count"] or counts["collected_count"] != counts["returned_items_count"]:
            reason = "число записей не согласовано"
        elif flags["truncated"] or source["next_offset"] is not None:
            reason = "страницы собраны не полностью"
        else:
            reason = "число объектов менялось при чтении"
        detail = ("сбор полон для этого снимка" if complete else "оценка ограничена: " + reason)
        add(category + ":coverage", category, "normal" if complete else "attention",
            f"Собрано {label}: {counts['collected_count']} из {counts['total_count']}; ошибок: {counts['error_count']}; partial={str(flags['partial']).lower()}. "
            f"По политике проекта COV1 {detail}. Это не подтверждает {limit}.",
            NO_ACTION if complete else "Откройте raw-артефакт сбора, проверьте ошибки и флаги неполноты; затем повторите read-only сбор. Не меняйте права доступа автоматически.",
            {evidence_id: {**{k: v for k, v in counts.items() if k != "returned_items_count"}, **flags, "next_offset": source["next_offset"]}}, "COV1",
            {"returned_items_count": {"formula": "count object entries in raw /items", "evidence_id": evidence_id, "result": counts["returned_items_count"]}})

    if len(signals) < 5 or len({signal["category"] for signal in signals}) < 4:
        raise WindowsSignalError("Evidence cannot support five signals across four categories")
    return {"version": 1, "policies": copy.deepcopy(POLICIES), "signals": signals,
            "inventory_sha256": hashlib.sha256(json.dumps(inventory, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}


def materialize_selection(response: dict, catalog: dict) -> list[dict]:
    """No text, assessment or evidence supplied by the model can cross this boundary."""
    if not isinstance(response, dict) or set(response) != {"selected_signal_ids"}:
        raise WindowsSignalError("Model must return only selected_signal_ids, never authored findings")
    ids = response["selected_signal_ids"]
    if not isinstance(ids, list) or len(ids) != 5 or any(not isinstance(value, str) for value in ids) or len(set(ids)) != 5:
        raise WindowsSignalError("Model must select exactly five distinct signals")
    index = {signal["signal_id"]: signal for signal in catalog["signals"]}
    if any(value not in index for value in ids):
        raise WindowsSignalError("Model selected an unknown signal")
    selected = [index[value] for value in ids]
    if len({signal["category"] for signal in selected}) < 4:
        raise WindowsSignalError("Model selection must cover at least four categories")
    return copy.deepcopy(selected)
