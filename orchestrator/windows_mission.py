"""End-to-end read-only Windows mission for the user goal "Проверь мой ПК".

The Windows Host remains the authority for the seven accepted inventory tools.
A separate CIM read independently verifies os_version. Raw tool evidence is
persisted before a configured local model receives a bounded summary for the
human-readable report.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path
import tempfile
from typing import Any

from .adapters import WINDOWS_READ_ONLY_OPERATIONS
from .agent_runtime import validate_response
from .windows_signals import (WindowsSignalError, build_windows_signals,
                              canonical_recommendation, materialize_selection)


class WindowsMissionError(RuntimeError):
    pass


REPORT_HEADINGS = (
    "# Проверка ПК",
    "## Система",
    "## Диски",
    "## Процессы",
    "## Службы",
    "## Автозагрузка",
    "## Установленные приложения",
    "## Проверка данных",
    "## AI-анализ модели",
    "## Вывод",
)
REPORT_INPUT_BUDGET = 8000
REPORT_FIELD_CHAR_LIMIT = 96
REPORT_MIN_SAMPLES = {
    "processes": 6,
    "services": 6,
    "installed_apps": 10,
}
MODEL_FINDINGS_MIN = 5
MODEL_FINDINGS_MAX = 5
MODEL_PROMPT_TOKEN_LIMIT = 6000


def _artifacts(context: dict) -> Path:
    root = Path(context["artifacts_dir"]).absolute()
    for part in (root, *root.parents):
        if part.is_symlink():
            raise WindowsMissionError("Windows mission artifacts may not use symlinks")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root.resolve()


def _write(root: Path, name: str, value: str | dict) -> dict:
    if "/" in name or "\\" in name or name in {"", ".", ".."}:
        raise WindowsMissionError("Invalid Windows mission artifact name")
    path = (root / name).resolve()
    if path.parent != root or path.is_symlink():
        raise WindowsMissionError("Windows mission artifact escaped its directory")
    encoded = (
        (json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        if isinstance(value, dict)
        else value.encode("utf-8")
    )
    if len(encoded) > 4 * 1024 * 1024:
        raise WindowsMissionError("Windows mission artifact exceeds the size bound")
    fd, temporary = tempfile.mkstemp(prefix=".windows-mission-", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return {
        "path": str(path),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "kind": path.suffix.lstrip(".") or "file",
        "summary": name,
    }


def _result(summary: str, evidence: list[dict], data: dict) -> dict:
    return {"summary": summary, "evidence": evidence, "data": data}


def _dependency(context: dict, key: str) -> dict:
    value = context.get("dependency_results", {}).get(key)
    if not isinstance(value, dict) or not isinstance(value.get("data"), dict):
        raise WindowsMissionError("Required Windows mission dependency is missing: " + key)
    return value["data"]


def _tool_data(context: dict, operation: str) -> dict:
    data = _dependency(context, "windows_" + operation)
    if data.get("tool") != operation or not isinstance(data.get("result"), dict):
        raise WindowsMissionError("Windows tool dependency has an invalid schema: " + operation)
    return data["result"]


def _normalize(value: Any) -> str:
    return " ".join(str(value).strip().casefold().split())


def _verify_os(engine, task: dict, context: dict) -> dict:
    host = _tool_data(context, "os_version")
    independent = engine.windows_adapter.independent_os_version()
    comparisons = {}
    for key in ("caption", "version", "build_number", "os_architecture"):
        comparisons[key] = _normalize(host.get(key)) == _normalize(independent.get(key))
    data = {
        "passed": all(comparisons.values()),
        "source": "Get-CimInstance Win32_OperatingSystem outside the Bridge/package context",
        "host": {key: host.get(key) for key in comparisons},
        "independent": {key: independent.get(key) for key in comparisons},
        "comparisons": comparisons,
    }
    evidence = [_write(_artifacts(context), "windows_os_verification.json", data)]
    return _result(
        "Independent Windows OS verification passed"
        if data["passed"]
        else "Independent Windows OS verification found a mismatch",
        evidence,
        data,
    )


def _compact_scalar(value: Any) -> Any:
    if isinstance(value, str):
        normalized = " ".join(value.split())
        if len(normalized) > REPORT_FIELD_CHAR_LIMIT:
            return normalized[: REPORT_FIELD_CHAR_LIMIT - 1] + "…"
        return normalized
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _compact_scalar(str(value))


def _compact_item(item: dict, keys: tuple[str, ...]) -> dict:
    return {
        key: _compact_scalar(item.get(key))
        for key in keys
        if key in item
    }


def _inventory_summary(source: dict, items: list[dict], sample_key: str, evidence_id: str) -> dict:
    return {
        "evidence_id": evidence_id,
        **{
            key: source.get(key)
            for key in ("total_count", "collected_count", "partial", "error_count", "pages_fetched")
        },
        sample_key: items,
    }


def _sampling_meta(total: int, selected: int) -> dict:
    return {
        "selected": selected,
        "available": total,
        "omitted_from_model_input": max(0, total - selected),
        "full_raw_evidence_retained": True,
    }


def _compact_inventory(context: dict) -> dict:
    values = {name: _tool_data(context, name) for name in WINDOWS_READ_ONLY_OPERATIONS}
    processes = values["list_processes"]
    services = values["services_query"]
    apps = values["installed_apps_query"]

    process_items = [
        {
            "evidence_id": f"process:{index + 1}",
            **_compact_item(item, ("pid", "process_name", "accessible", "error_code")),
        }
        for index, item in enumerate(processes.get("items", []))
        if isinstance(item, dict)
    ][:32]

    service_items = []
    for item in services.get("items", []):
        if not isinstance(item, dict):
            continue
        state = _normalize(item.get("state"))
        start_mode = _normalize(item.get("start_mode"))
        if state == "running" or start_mode in {"auto", "automatic"}:
            service_items.append({
                "evidence_id": f"service:{len(service_items) + 1}",
                **_compact_item(
                    item,
                    ("service_name", "display_name", "state", "start_mode", "process_id"),
                ),
            })
        if len(service_items) >= 32:
            break

    app_items = [
        {
            "evidence_id": f"app:{index + 1}",
            **_compact_item(item, ("name", "version", "publisher", "install_date")),
        }
        for index, item in enumerate(apps.get("items", []))
        if isinstance(item, dict)
    ][:48]

    disk_items = [
        {
            "evidence_id": f"disk:{index + 1}",
            **_compact_item(
                item,
                (
                    "root",
                    "drive_type",
                    "filesystem",
                    "total_bytes",
                    "free_bytes",
                    "available_bytes",
                    "accessible",
                    "error_code",
                ),
            ),
        }
        for index, item in enumerate(values["disk_summary"].get("items", []))
        if isinstance(item, dict)
    ][:16]

    startup_items = [
        {
            "evidence_id": f"startup:{index + 1}",
            **_compact_item(
                item,
                ("name", "source", "scope", "registry_view"),
            ),
        }
        for index, item in enumerate(values["startup_items_query"].get("items", []))
        if isinstance(item, dict)
    ][:24]

    compact = {
        "system_info": {
            "evidence_id": "system:summary",
            **{
                key: _compact_scalar(value)
                for key, value in values["system_info"].items()
            },
        },
        "os_version": {
            "evidence_id": "os:version",
            **{
                key: _compact_scalar(value)
                for key, value in values["os_version"].items()
            },
        },
        "disk_summary": {
            "evidence_id": "disks:summary",
            **{
                key: values["disk_summary"].get(key)
                for key in ("truncated", "next_offset")
            },
            "items": disk_items,
        },
        "processes": _inventory_summary(processes, process_items, "sample", "processes:summary"),
        "services": _inventory_summary(services, service_items, "running_or_automatic_sample", "services:summary"),
        "startup_items": _inventory_summary(values["startup_items_query"], startup_items, "sample", "startup:summary"),
        "installed_apps": _inventory_summary(apps, app_items, "apps", "apps:summary"),
        "independent_os_verification": {
            "evidence_id": "os:verification",
            **_dependency(context, "windows_verify_os"),
        },
        "report_input_sampling": {},
        "raw_evidence_note": (
            "Full unabridged tool results are stored as mission JSON artifacts; "
            "the local model receives a bounded deterministic sample only."
        ),
    }

    samples = {
        "processes": compact["processes"]["sample"],
        "services": compact["services"]["running_or_automatic_sample"],
        "installed_apps": compact["installed_apps"]["apps"],
    }
    available = {
        "processes": len([item for item in processes.get("items", []) if isinstance(item, dict)]),
        "services": len([
            item
            for item in services.get("items", [])
            if isinstance(item, dict)
            and (
                _normalize(item.get("state")) == "running"
                or _normalize(item.get("start_mode")) in {"auto", "automatic"}
            )
        ]),
        "installed_apps": len([item for item in apps.get("items", []) if isinstance(item, dict)]),
    }

    def refresh_sampling_metadata() -> None:
        compact["report_input_sampling"] = {
            name: _sampling_meta(available[name], len(samples[name]))
            for name in ("processes", "services", "installed_apps")
        }

    refresh_sampling_metadata()
    while len(json.dumps(compact, ensure_ascii=False, separators=(",", ":"))) > REPORT_INPUT_BUDGET:
        candidates = [
            name
            for name in ("installed_apps", "services", "processes")
            if len(samples[name]) > REPORT_MIN_SAMPLES[name]
        ]
        if not candidates:
            raise WindowsMissionError("Bounded Windows report input exceeded the model context budget")
        largest = max(candidates, key=lambda name: len(samples[name]))
        samples[largest].pop()
        refresh_sampling_metadata()

    encoded = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
    if len(encoded) > REPORT_INPUT_BUDGET:
        raise WindowsMissionError("Bounded Windows report input exceeded the model context budget")
    return compact

def _report_requirements(inventory: dict) -> list[str]:
    system = inventory["system_info"]
    os_version = inventory["os_version"]
    process_partial = "да" if inventory["processes"].get("partial") is True else "нет"
    return [
        "Компьютер: " + str(system.get("computer_name", "")).strip(),
        "Build Windows: " + str(os_version.get("build_number", "")).strip(),
        "Процессов: " + str(inventory["processes"].get("total_count", "")).strip(),
        "Служб: " + str(inventory["services"].get("total_count", "")).strip(),
        "Автозагрузка: " + str(inventory["startup_items"].get("total_count", "")).strip(),
        "Установлено приложений: " + str(inventory["installed_apps"].get("total_count", "")).strip(),
        "Список процессов частичный: " + process_partial,
        "Независимая сверка OS: PASS",
    ]


def _evidence_index(inventory: dict) -> dict[str, str]:
    index: dict[str, str] = {}

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            evidence_id = value.get("evidence_id")
            if isinstance(evidence_id, str):
                parts = []
                for key, item in value.items():
                    if key == "evidence_id" or isinstance(item, (dict, list)):
                        continue
                    parts.append(f"{key}={item}")
                summary = "; ".join(parts).strip()
                if not summary:
                    summary = evidence_id
                index[evidence_id] = summary[:900]
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(inventory)
    return index


def _evidence_claim_values(inventory: dict) -> dict[str, set[str]]:
    """Snapshot names/values and safe aliases carried by each concrete evidence object."""
    index: dict[str, set[str]] = {}

    def aliases(key: str, value: Any) -> set[str]:
        if value is None or isinstance(value, bool) or not isinstance(value, (str, int, float)):
            return set()
        text = " ".join(str(value).split()).casefold()
        if not text:
            return set()
        result = set()
        if (isinstance(value, str) and len(text) >= 2) or (
            isinstance(value, (int, float)) and len(text) >= 2
        ):
            result.add(text)
        if isinstance(value, str):
            for token in re.findall(r"[a-zа-яё][a-zа-яё0-9_.:+-]{1,}", text, flags=re.IGNORECASE):
                token = token.casefold()
                if len(token) >= 3 or any(char.isdigit() for char in token):
                    result.add(token)
            for number in re.findall(r"\d+(?:[.,]\d+)?", text):
                normalized = number.replace(",", ".")
                if len(normalized) >= 2:
                    result.add(normalized)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and key.endswith("_bytes") and value >= 0:
            for divisor in (1_000_000_000, 1024 ** 3):
                converted = float(value) / divisor
                result.add(str(int(round(converted))))
                result.add(f"{converted:.1f}".rstrip("0").rstrip("."))
        return {claim for claim in result if len(claim) >= 2}

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            evidence_id = value.get("evidence_id")
            if isinstance(evidence_id, str):
                claims = set()
                scalar_values = {}
                for key, item in value.items():
                    if key == "evidence_id" or isinstance(item, (dict, list)):
                        continue
                    claims.update(aliases(key, item))
                    scalar_values[key] = item
                for numerator_key, denominator_key in (
                    ("free_bytes", "total_bytes"),
                    ("available_bytes", "total_bytes"),
                    ("available_physical_memory_bytes", "physical_memory_bytes"),
                ):
                    numerator = scalar_values.get(numerator_key)
                    denominator = scalar_values.get(denominator_key)
                    if (
                        isinstance(numerator, (int, float))
                        and not isinstance(numerator, bool)
                        and isinstance(denominator, (int, float))
                        and not isinstance(denominator, bool)
                        and denominator > 0
                    ):
                        percent = 100.0 * float(numerator) / float(denominator)
                        claims.add(str(int(round(percent))))
                        claims.add(f"{percent:.1f}".rstrip("0").rstrip("."))
                index[evidence_id] = claims
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(inventory)
    return index


def _claim_mentioned(claim: str, observation: str) -> bool:
    if re.fullmatch(r"[a-zа-яё0-9_.:+-]+", claim, flags=re.IGNORECASE):
        return re.search(
            r"(?<![a-zа-яё0-9_])" + re.escape(claim) + r"(?![a-zа-яё0-9_])",
            observation,
            flags=re.IGNORECASE,
        ) is not None
    return claim in observation.casefold()


def _category_evidence_prefixes(category: str) -> tuple[str, ...]:
    return {
        "system": ("system:", "os:"),
        "disk": ("disk:", "disks:"),
        "processes": ("process:", "processes:"),
        "services": ("service:", "services:"),
        "startup": ("startup:",),
        "applications": ("app:", "apps:"),
    }[category]


def _uncovered_snapshot_claims(
    category: str,
    observation: str,
    evidence_ids: list[str],
    inventory: dict,
) -> list[str]:
    """Find category-local snapshot claims not covered by the finding's selected evidence."""
    claim_index = _evidence_claim_values(inventory)
    selected = set()
    for evidence_id in evidence_ids:
        selected.update(claim_index.get(evidence_id, set()))

    prefixes = _category_evidence_prefixes(category)
    relevant_claims = set()
    for evidence_id, claims in claim_index.items():
        if evidence_id.startswith(prefixes):
            relevant_claims.update(claims)

    uncovered = {
        claim
        for claim in relevant_claims
        if _claim_mentioned(claim, observation) and claim not in selected
    }

    for number in re.findall(r"(?<![a-zа-яё0-9_])\d+(?:[.,]\d+)?", observation, flags=re.IGNORECASE):
        normalized = number.replace(",", ".")
        if normalized not in selected:
            uncovered.add("number:" + normalized)

    return sorted(uncovered, key=lambda value: (-len(value), value))[:8]


def _validate_model_findings(response: dict, inventory: dict) -> list[dict]:
    """Historical authored-finding contract; live reports use signal ID selection."""
    if not isinstance(response, dict) or set(response) != {"findings"}:
        raise WindowsMissionError("Local model findings payload contains unexpected fields")
    findings = response.get("findings")
    if not isinstance(findings, list) or not MODEL_FINDINGS_MIN <= len(findings) <= MODEL_FINDINGS_MAX:
        raise WindowsMissionError("Local model must return exactly five Windows findings")

    evidence = _evidence_index(inventory)
    allowed_categories = {"system", "disk", "processes", "services", "startup", "applications"}
    allowed_assessments = {"normal", "attention", "suspicious"}
    cleaned = []
    seen_observations = set()
    categories = set()
    for item in findings:
        required = {"category", "assessment", "observation", "evidence_ids", "recommendation"}
        if not isinstance(item, dict) or set(item) != required:
            raise WindowsMissionError("Local model Windows finding has an invalid schema")
        category = item["category"]
        assessment = item["assessment"]
        observation = " ".join(item["observation"].split()) if isinstance(item["observation"], str) else ""
        recommendation = canonical_recommendation(item["recommendation"]) if isinstance(item["recommendation"], str) else ""
        evidence_ids = item["evidence_ids"]
        if category not in allowed_categories or assessment not in allowed_assessments:
            raise WindowsMissionError("Local model Windows finding category/assessment is invalid")
        if not 20 <= len(observation) <= 260 or not 10 <= len(recommendation) <= 220:
            raise WindowsMissionError("Local model Windows finding text is outside bounds")
        if recommendation[-1] not in ".!?":
            raise WindowsMissionError("Local model Windows recommendation must be a complete sentence")
        if observation.casefold() in seen_observations:
            raise WindowsMissionError("Local model Windows findings must be distinct")
        if (
            not isinstance(evidence_ids, list)
            or not 1 <= len(evidence_ids) <= 5
            or len(set(evidence_ids)) != len(evidence_ids)
            or any(not isinstance(value, str) or value not in evidence for value in evidence_ids)
        ):
            raise WindowsMissionError("Local model Windows finding is not grounded in snapshot evidence")
        uncovered = _uncovered_snapshot_claims(category, observation, evidence_ids, inventory)
        if uncovered:
            raise WindowsMissionError(
                "Local model Windows finding names snapshot values without matching evidence_ids: "
                + ", ".join(uncovered)
            )
        lowered = (observation + "\n" + recommendation).casefold()
        if any(marker in lowered for marker in ("todo", "placeholder", "example data", "пример данных")):
            raise WindowsMissionError("Local model Windows findings contain placeholder text")
        seen_observations.add(observation.casefold())
        categories.add(category)
        cleaned.append({
            "category": category,
            "assessment": assessment,
            "observation": observation,
            "evidence_ids": list(evidence_ids),
            "recommendation": recommendation,
        })
    if len(categories) < 4:
        raise WindowsMissionError("Local model Windows findings must cover at least four analysis categories")
    return cleaned


def _format_gib(value: Any) -> str:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        return "неизвестно"
    return f"{value / (1024 ** 3):.1f} ГБ"


def _deterministic_report(inventory: dict, findings: list[dict]) -> str:
    system = inventory["system_info"]
    os_version = inventory["os_version"]
    disks = inventory["disk_summary"].get("items", [])
    processes = inventory["processes"]
    services = inventory["services"]
    startup = inventory["startup_items"]
    apps = inventory["installed_apps"]
    evidence = _evidence_index(inventory)

    lines = [
        "# Проверка ПК",
        "",
        "## Система",
        "Компьютер: " + str(system.get("computer_name", "")).strip(),
        "Build Windows: " + str(os_version.get("build_number", "")).strip(),
        "Windows: " + str(os_version.get("caption", "")).strip(),
        "Версия: " + str(os_version.get("version", "")).strip(),
        "Архитектура: " + str(system.get("architecture", "")).strip(),
        "Логических процессоров: " + str(system.get("logical_processors", "")).strip(),
        "Оперативная память: " + _format_gib(system.get("physical_memory_bytes")),
        "Доступно памяти: " + _format_gib(system.get("available_physical_memory_bytes")),
        "Загрузка памяти: " + str(system.get("memory_load_percent", "")).strip() + "%",
        "",
        "## Диски",
    ]
    if disks:
        for disk in disks:
            root = str(disk.get("root", "")).strip() or "диск"
            filesystem = str(disk.get("filesystem", "")).strip() or "неизвестная ФС"
            lines.append(
                f"- {root} — {filesystem}; свободно {_format_gib(disk.get('free_bytes'))} "
                f"из {_format_gib(disk.get('total_bytes'))}."
            )
    else:
        lines.append("Доступных локальных дисков в полученных данных нет.")

    lines.extend([
        "",
        "## Процессы",
        "Процессов: " + str(processes.get("total_count", "")).strip(),
        "Список процессов частичный: " + ("да" if processes.get("partial") is True else "нет"),
    ])
    process_names = [
        str(item.get("process_name", "")).strip()
        for item in processes.get("sample", [])
        if isinstance(item, dict) and str(item.get("process_name", "")).strip()
    ][:12]
    if process_names:
        lines.append("Примеры процессов: " + ", ".join(process_names) + ".")
    if processes.get("partial") is True:
        lines.append(
            "Часть защищённых процессов недоступна обычному пользователю; "
            "это не означает ошибку всей проверки."
        )

    lines.extend(["", "## Службы", "Служб: " + str(services.get("total_count", "")).strip()])
    service_names = [
        str(item.get("display_name") or item.get("service_name") or "").strip()
        for item in services.get("running_or_automatic_sample", [])
        if isinstance(item, dict)
        and str(item.get("display_name") or item.get("service_name") or "").strip()
    ][:12]
    if service_names:
        lines.append("Примеры активных/автоматических служб: " + ", ".join(service_names) + ".")

    lines.extend(["", "## Автозагрузка", "Автозагрузка: " + str(startup.get("total_count", "")).strip()])
    startup_names = [
        str(item.get("name", "")).strip()
        for item in startup.get("sample", [])
        if isinstance(item, dict) and str(item.get("name", "")).strip()
    ][:12]
    if startup_names:
        lines.append("Элементы автозагрузки: " + ", ".join(startup_names) + ".")

    lines.extend(["", "## Установленные приложения", "Установлено приложений: " + str(apps.get("total_count", "")).strip()])
    app_names = []
    for item in apps.get("apps", [])[:15]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        version = str(item.get("version", "")).strip()
        if name:
            app_names.append(name + ((" " + version) if version else ""))
    if app_names:
        lines.append("Примеры установленных приложений: " + ", ".join(app_names) + ".")

    lines.extend([
        "",
        "## Проверка данных",
        "Независимая сверка OS: PASS",
        "Основные сведения Windows независимо сверены через Get-CimInstance Win32_OperatingSystem.",
        "Полные необрезанные результаты семи read-only инструментов сохранены как отдельные JSON-артефакты.",
        "",
        "## AI-анализ модели",
        "Локальная модель выбрала и упорядочила сигналы. Оценки, тексты и рекомендации "
        "вычислены детерминированно из snapshot и явных правил проекта; модель не автор этих утверждений.",
    ])
    for number, finding in enumerate(findings, 1):
        assessment = {
            "normal": "норма",
            "attention": "внимание",
            "suspicious": "подозрительно",
        }[finding["assessment"]]
        lines.append(f"{number}. [{assessment}] {finding['observation']}")
        lines.append(
            "   Основание: "
            + " | ".join(
                f"{evidence_id}: {evidence[evidence_id]}"
                for evidence_id in finding["evidence_ids"]
            )
        )
        if "signal_id" in finding:
            lines.append("   Сигнал: " + finding["signal_id"] + "; правило: " + finding["basis"]["rule_id"])
        lines.append("   Рекомендация: " + finding["recommendation"])

    lines.extend([
        "",
        "## Вывод",
        "Read-only проверка завершена без изменения Windows. "
        "Выше приведены выбранные локальной моделью детерминированные сигналы с основаниями в snapshot. "
        "Пороговые оценки — политика проекта, а не гарантия здоровья Windows.",
    ])

    report = "\n".join(lines).strip() + "\n"
    if len(report) > 60000:
        raise WindowsMissionError("Deterministic Windows report exceeded the size bound")
    return report

def _generate_report(engine, task: dict, context: dict) -> dict:
    inventory = _compact_inventory(context)
    provider_status = engine.agent_provider.status()
    if not isinstance(provider_status, dict) or provider_status.get("available") is not True:
        raise WindowsMissionError("A healthy configured local model is required for Windows analysis")
    if not str(provider_status.get("backend", "")).startswith("local-"):
        raise WindowsMissionError("Windows analysis requires the configured local model, not a cloud fallback")

    catalog = build_windows_signals(_signal_inventory(context, inventory))
    root = _artifacts(context)
    signal_capture = {"catalog": catalog, "raw_evidence": _signal_provenance(root, inventory)}
    signal_evidence = _write(root, "windows_analysis_signals.json", signal_capture)
    system_prompt = (
        "Выбери и упорядочь по полезности ровно пять разных signal_id из предложенных signals. "
        "Сначала учитывай ограничения и attention, затем охвати минимум четыре разные category. "
        "Все оценки и тексты уже вычислены по evidence и явным правилам проекта. "
        "Ты только приоритизируешь: не пиши новые факты, объяснения, observation или recommendation. "
        "Верни только JSON с единственным ключом selected_signal_ids: массив из пяти существующих ID."
    )
    base_input = {
        "goal": context.get("goal", ""),
        "signals": [{key: value for key, value in signal.items() if key != "basis"}
                    for signal in catalog["signals"]],
        "policies": catalog["policies"],
        "requested_output": "exactly 5 distinct selected_signal_ids, at least 4 categories; rank only",
    }

    response = None
    request_input = copy.deepcopy(base_input)
    try:
        response = engine.agent_provider.complete({
            "system": system_prompt,
            "input": request_input,
            "complexity": "complex",
            "response_profile": "windows_findings",
        })
        findings = materialize_selection(response, catalog)
    except Exception as exc:
        root = _artifacts(context)
        failure_metrics = getattr(engine.agent_provider, "metrics", {})
        if not isinstance(failure_metrics, dict):
            failure_metrics = {}
        request_capture = {
            "system_prompt": system_prompt,
            "input": request_input,
            "response_profile": "windows_findings",
            "model_attempt": 1,
        }
        failure_capture = {
            "backend": provider_status.get("backend"),
            "model": provider_status.get("strong_model") or provider_status.get("model"),
            "response": response,
            "signal_catalog_path": signal_evidence["path"],
            "raw_envelope": getattr(engine.agent_provider, "last_envelope", None),
            "metrics": failure_metrics,
            "findings": [],
            "findings_count": 0,
            "failed": True,
            "error_type": type(exc).__name__,
            "error": str(exc)[:1200],
            "provider_rejections": getattr(exc, "provider_rejections", None),
        }
        _write(root, "windows_model_request.json", request_capture)
        _write(root, "windows_model_analysis.json", failure_capture)
        raise

    metrics = getattr(engine.agent_provider, "metrics", {})
    if not isinstance(metrics, dict):
        metrics = {}
    usage = metrics.get("usage") if isinstance(metrics.get("usage"), dict) else {}
    prompt_tokens = usage.get("prompt_tokens")
    completion_tokens = usage.get("completion_tokens")
    if (
        type(prompt_tokens) is not int
        or prompt_tokens <= 0
        or prompt_tokens > MODEL_PROMPT_TOKEN_LIMIT
        or type(completion_tokens) is not int
        or completion_tokens <= 0
        or metrics.get("finish_reason") != "stop"
    ):
        raise WindowsMissionError("Local model diagnostics indicate truncated or incomplete Windows analysis")

    report = _deterministic_report(inventory, findings)
    missing = [heading for heading in REPORT_HEADINGS if heading not in report]
    missing.extend(
        "fact:" + value
        for value in _report_requirements(inventory)
        if value and value not in report
    )
    if missing:
        raise WindowsMissionError("Deterministic Windows report omitted required evidence markers")
    if not all(
        finding["observation"] in report and finding["recommendation"] in report
        for finding in findings
    ):
        raise WindowsMissionError("Windows report omitted selected deterministic signal text")

    root = _artifacts(context)
    request_capture = {
        "system_prompt": system_prompt,
        "input": base_input,
        "response_profile": "windows_findings",
        "model_attempt": 1,
    }
    analysis_capture = {
        "backend": provider_status.get("backend"),
        "model": provider_status.get("strong_model") or provider_status.get("model"),
        "response": response,
        "raw_envelope": getattr(engine.agent_provider, "last_envelope", None),
        "metrics": metrics,
        "findings": findings,
        "findings_count": len(findings),
        "selected_signal_ids": response["selected_signal_ids"],
        "signal_catalog_path": signal_evidence["path"],
        "signal_catalog_sha256": signal_evidence["sha256"],
        "model_attempt": 1,
        "input_sha256": hashlib.sha256(
            json.dumps(base_input, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
    }
    request_evidence = _write(root, "windows_model_request.json", request_capture)
    analysis_evidence = _write(root, "windows_model_analysis.json", analysis_capture)
    report_evidence = _write(root, "windows_report.md", report)
    metadata = {
        "backend": analysis_capture["backend"],
        "model": analysis_capture["model"],
        "findings": findings,
        "findings_count": len(findings),
        "report_sha256": report_evidence["sha256"],
        "report_builder": "deterministic-signals-with-model-selection",
        "local_model_role": "required-signal-selection",
        "independent_os_verified": _dependency(context, "windows_verify_os").get("passed") is True,
        "model_finish_reason": metrics.get("finish_reason"),
        "model_usage": usage,
        "model_analysis_path": analysis_evidence["path"],
        "model_request_path": request_evidence["path"],
        "signal_catalog_path": signal_evidence["path"],
        "signal_catalog_sha256": signal_evidence["sha256"],
        "selected_signal_ids": response["selected_signal_ids"],
    }
    metadata_evidence = _write(root, "windows_report_metadata.json", metadata)
    return _result(
        "Generated verified Windows PC report with required grounded local-model analysis",
        [report_evidence, metadata_evidence, analysis_evidence, request_evidence, signal_evidence],
        {
            "report_path": report_evidence["path"],
            "report_sha256": report_evidence["sha256"],
            "backend": metadata["backend"],
            "model": metadata["model"],
            "findings": findings,
            "findings_count": len(findings),
            "report_builder": metadata["report_builder"],
            "local_model_role": metadata["local_model_role"],
            "independent_os_verified": metadata["independent_os_verified"],
            "model_finish_reason": metadata["model_finish_reason"],
            "model_usage": usage,
            "model_analysis_path": metadata["model_analysis_path"],
            "model_request_path": metadata["model_request_path"],
        },
    )

def _signal_inventory(context: dict, compact: dict) -> dict:
    # Full collection metadata stays outside the legacy display-sampling budget.
    # Never infer complete coverage from the bounded samples in the report.
    result = copy.deepcopy(compact)
    for key, tool in (("processes", "list_processes"), ("services", "services_query"),
                      ("startup_items", "startup_items_query"), ("installed_apps", "installed_apps_query")):
        raw = _tool_data(context, tool)
        result[key].update({field: raw.get(field) for field in
                           ("truncated", "next_offset", "reported_total_count_changed_during_read")})
        result[key]["returned_items_count"] = len([item for item in raw.get("items", []) if isinstance(item, dict)])
    return result


def _signal_provenance(root: Path, inventory: dict) -> dict:
    origins = {
        "system:summary": ("windows_system_info.json", ""),
        "os:verification": ("windows_os_verification.json", ""),
        "processes:summary": ("windows_list_processes.json", ""),
        "services:summary": ("windows_services_query.json", ""),
        "startup:summary": ("windows_startup_items_query.json", ""),
        "apps:summary": ("windows_installed_apps_query.json", ""),
    }
    for disk in inventory["disk_summary"]["items"]:
        origins[disk["evidence_id"]] = ("windows_disk_summary.json", "/items/" + str(int(disk["evidence_id"].split(":")[1]) - 1))
    for name, _ in origins.values():
        _read_signal_artifact(root, name)
    return {evidence_id: {"artifact": name, "json_pointer": pointer,
                          "sha256": hashlib.sha256((root / name).read_bytes()).hexdigest()}
            for evidence_id, (name, pointer) in origins.items()}


def _read_signal_artifact(root: Path, name: str) -> dict:
    path = root / name
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
        raise WindowsMissionError("Missing or invalid signal evidence artifact")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise WindowsMissionError("Invalid signal artifact schema")
    return value


def _verify_selected_signal_evidence(root: Path, context: dict, report_data: dict) -> bool:
    try:
        captured = _read_signal_artifact(root, "windows_analysis_signals.json")
        # Rebuild dependency input from raw files, not from model/report claims.
        raw_context = {"dependency_results": {
            "windows_" + name: {"data": {"tool": name, "result": _read_signal_artifact(root, "windows_" + name + ".json")}}
            for name in WINDOWS_READ_ONLY_OPERATIONS}}
        raw_context["dependency_results"]["windows_verify_os"] = {
            "data": _read_signal_artifact(root, "windows_os_verification.json")}
        inventory = _compact_inventory(raw_context)
        expected = {"catalog": build_windows_signals(_signal_inventory(raw_context, inventory)), "raw_evidence": _signal_provenance(root, inventory)}
        analysis = _read_signal_artifact(root, "windows_model_analysis.json")
        request = _read_signal_artifact(root, "windows_model_request.json")
        selected = materialize_selection(analysis["response"], expected["catalog"])
        metrics = analysis["metrics"]
        usage = metrics.get("usage", {})
        return (type(usage.get("prompt_tokens")) is int and 0 < usage["prompt_tokens"] <= MODEL_PROMPT_TOKEN_LIMIT
                and type(usage.get("completion_tokens")) is int and usage["completion_tokens"] > 0
                and usage == report_data.get("model_usage")
                and captured == expected and selected == analysis["findings"] == report_data["findings"]
                and analysis.get("model_attempt") == request.get("model_attempt") == 1
                and request["input"]["signals"] == [{k: v for k, v in signal.items() if k != "basis"} for signal in expected["catalog"]["signals"]]
                and request["input"]["policies"] == expected["catalog"]["policies"]
                and analysis.get("signal_catalog_sha256") == hashlib.sha256((root / "windows_analysis_signals.json").read_bytes()).hexdigest()
                and metrics.get("reasoning_effort") == "none" and metrics.get("max_tokens") == 4500
                and metrics.get("temperature") == 0 and metrics.get("finish_reason") == "stop")
    except (KeyError, TypeError, ValueError, OSError, WindowsMissionError):
        return False


def _accept(engine, task: dict, context: dict) -> dict:
    root = _artifacts(context)
    report_data = _dependency(context, "windows_report")
    verification = _dependency(context, "windows_verify_os")
    report_path = Path(report_data.get("report_path", ""))
    report = ""
    if report_path.is_file() and report_path.resolve().parent == root:
        encoded = report_path.read_bytes()
        if len(encoded) <= 128 * 1024:
            report = encoded.decode("utf-8", errors="strict")
    tool_results = {name: _tool_data(context, name) for name in WINDOWS_READ_ONLY_OPERATIONS}
    required_facts = [
        "Компьютер: " + str(tool_results["system_info"].get("computer_name", "")).strip(),
        "Build Windows: " + str(tool_results["os_version"].get("build_number", "")).strip(),
        "Процессов: " + str(tool_results["list_processes"].get("total_count", "")).strip(),
        "Служб: " + str(tool_results["services_query"].get("total_count", "")).strip(),
        "Автозагрузка: " + str(tool_results["startup_items_query"].get("total_count", "")).strip(),
        "Установлено приложений: " + str(tool_results["installed_apps_query"].get("total_count", "")).strip(),
        "Список процессов частичный: "
        + ("да" if tool_results["list_processes"].get("partial") is True else "нет"),
        "Независимая сверка OS: PASS",
    ]
    raw_files = [root / ("windows_" + name + ".json") for name in WINDOWS_READ_ONLY_OPERATIONS]
    criteria = {
        "seven_real_tool_results": len(tool_results) == 7 and all(isinstance(value, dict) and value for value in tool_results.values()),
        "raw_evidence_present": all(path.is_file() and 0 < path.stat().st_size <= 4 * 1024 * 1024 for path in raw_files),
        "independent_os_verification": verification.get("passed") is True,
        "report_exists": bool(report),
        "report_hash_matches": bool(report) and hashlib.sha256(report.encode("utf-8")).hexdigest() == report_data.get("report_sha256"),
        "required_sections_present": bool(report) and all(heading in report for heading in REPORT_HEADINGS),
        "real_values_present": bool(report) and all(value and value in report for value in required_facts),
        "no_placeholder_text": bool(report) and not any(
            marker in report.casefold() for marker in ("todo", "placeholder", "example data", "пример данных")
        ),
        "local_model_used": str(report_data.get("backend", "")).startswith("local-"),
        "model_findings_minimum": isinstance(report_data.get("findings"), list)
        and len(report_data.get("findings", [])) == MODEL_FINDINGS_MIN,
        "deterministic_signal_trace_verified": _verify_selected_signal_evidence(root, context, report_data),
        "model_findings_grounded": isinstance(report_data.get("findings"), list)
        and all(
            isinstance(item, dict)
            and isinstance(item.get("evidence_ids"), list)
            and item["evidence_ids"]
            for item in report_data.get("findings", [])
        ),
        "model_analysis_section_present": "## AI-анализ модели" in report,
        "model_analysis_text_present": isinstance(report_data.get("findings"), list)
        and all(
            item.get("observation") in report and item.get("recommendation") in report
            for item in report_data.get("findings", [])
            if isinstance(item, dict)
        ),
        "model_finish_reason_stop": report_data.get("model_finish_reason") == "stop",
        "model_prompt_within_context_budget": isinstance(report_data.get("model_usage"), dict)
        and type(report_data["model_usage"].get("prompt_tokens")) is int
        and 0 < report_data["model_usage"]["prompt_tokens"] <= MODEL_PROMPT_TOKEN_LIMIT,
    }
    data = {
        "passed": all(criteria.values()),
        "criteria": criteria,
        "accepted_scope": "Read-only Windows user scenario: Проверь мой ПК",
        "tools": list(WINDOWS_READ_ONLY_OPERATIONS),
        "report": str(report_path) if report else None,
    }
    evidence = [_write(root, "windows_acceptance.json", data)]
    return _result(
        "Windows PC user scenario accepted on real evidence"
        if data["passed"]
        else "Windows PC user scenario rejected because an acceptance criterion failed",
        evidence,
        data,
    )


def execute(engine, task: dict, mission: dict, context: dict) -> dict:
    operation = task.get("operation")
    role = task.get("role")
    if operation == "windows_tool":
        if role != "WINDOWS":
            raise WindowsMissionError("Only the WINDOWS role may invoke Windows inventory tools")
        tool = task.get("payload", {}).get("tool")
        if tool not in WINDOWS_READ_ONLY_OPERATIONS:
            raise WindowsMissionError("Windows mission requested a tool outside the read-only allowlist")
        value = engine.windows_adapter.execute(tool)
        evidence = [_write(_artifacts(context), "windows_" + tool + ".json", value)]
        return _result(
            "Collected real Windows " + tool,
            evidence,
            {"tool": tool, "result": value},
        )
    if operation == "windows_verify_os":
        if role != "QA":
            raise WindowsMissionError("Independent Windows verification requires QA role")
        return _verify_os(engine, task, context)
    if operation == "windows_report":
        if role != "ORCHESTRATOR":
            raise WindowsMissionError("Windows report generation requires ORCHESTRATOR role")
        return _generate_report(engine, task, context)
    if operation == "windows_acceptance":
        if role != "PRODUCT_ACCEPTANCE":
            raise WindowsMissionError("Windows acceptance requires PRODUCT_ACCEPTANCE role")
        return _accept(engine, task, context)
    raise WindowsMissionError("Unknown Windows mission operation")
