"""Validate the OWASP policy and run the project's configured security checks."""

import argparse
import json
import subprocess
import sys
from pathlib import Path


CONTROL_IDS = {f"A{number:02}" for number in range(1, 11)}
CHECK_KINDS = {"secrets", "sast", "dependencies", "security-tests"}


def local_file(root, value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("La ruta de evidencia debe ser un archivo local.")
    path = (root / value).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"Archivo ausente o fuera del proyecto: {value}")
    return path


def validate(plan, root, policy_only):
    errors = []
    if plan.get("schema_version") != 1:
        errors.append("schema_version debe ser 1.")
    if plan.get("standard") != "OWASP Top 10:2025":
        errors.append("Estándar OWASP incorrecto.")
    if plan.get("verification_standard") != "OWASP ASVS 5.0.0":
        errors.append("Falta la referencia ASVS versionada.")
    if plan.get("target_level") != "L3-applicable":
        errors.append("El objetivo debe ser L3-applicable.")
    controls = plan.get("controls")
    checks = plan.get("checks")
    if not isinstance(controls, list) or not all(isinstance(c, dict) for c in controls):
        return errors + ["controls debe ser una lista de controles."], []
    if not isinstance(checks, list) or not all(isinstance(c, dict) for c in checks):
        return errors + ["checks debe ser una lista de comprobaciones."], []
    if len(controls) != 10 or {c.get("id") for c in controls} != CONTROL_IDS:
        errors.append("Se necesitan A01 a A10, una vez cada uno.")
    if len(checks) != 4 or {c.get("kind") for c in checks} != CHECK_KINDS:
        errors.append("Se requieren las cuatro familias de comprobaciones, sin duplicados.")
    for control in controls:
        if control.get("status") not in {"pending", "implemented", "not-applicable"}:
            errors.append(f"Estado inválido en {control.get('id')}.")
    for check in checks:
        command = check.get("command")
        if not isinstance(command, list) or not all(isinstance(v, str) and v.strip() for v in command):
            errors.append(f"Comando inválido en {check.get('kind')}.")
        timeout = check.get("timeout_seconds")
        if type(timeout) is not int or not 1 <= timeout <= 3600:
            errors.append(f"Timeout inválido en {check.get('kind')}.")
    if policy_only:
        return errors, checks
    if not isinstance(plan.get("owner"), str) or not plan["owner"].strip():
        errors.append("Falta el responsable de seguridad.")
    for key in ("threat_model", "asvs_matrix", "operations_plan"):
        try:
            path = local_file(root, plan.get(key))
            if "[PENDIENTE]" in path.read_text(encoding="utf-8-sig"):
                errors.append(f"Completar {key}: conserva [PENDIENTE].")
        except (ValueError, OSError, UnicodeError) as exc:
            errors.append(f"{key}: {exc}")
    for control in controls:
        identifier = control.get("id")
        if control.get("status") == "pending":
            errors.append(f"{identifier} pendiente.")
        if not isinstance(control.get("reviewed_by"), str) or not control["reviewed_by"].strip():
            errors.append(f"{identifier} sin revisor identificado.")
        if control.get("status") == "not-applicable" and not str(control.get("reason", "")).strip():
            errors.append(f"{identifier} requiere justificación de no aplicabilidad.")
        evidence = control.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            errors.append(f"{identifier} requiere evidencia local revisable.")
            continue
        for value in evidence:
            try:
                path = local_file(root, value)
                if path.stat().st_size == 0:
                    errors.append(f"{identifier} tiene una evidencia vacía.")
            except (ValueError, OSError) as exc:
                errors.append(f"{identifier}: {exc}")
    for check in checks:
        if not check.get("command"):
            errors.append(f"Configurar el comando real de {check.get('kind')}.")
    return errors, checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--policy-only", action="store_true", help="Valida estructura, sin aprobar seguridad de aplicación.")
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        plan = json.loads((root / "security/security-plan.json").read_text(encoding="utf-8-sig"))
        if not isinstance(plan, dict):
            raise ValueError("El plan debe ser un objeto JSON.")
        errors, checks = validate(plan, root, args.policy_only)
    except (OSError, ValueError, TypeError) as exc:
        print(f"ERROR de configuración: {exc}", file=sys.stderr)
        return 1
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if args.policy_only:
        print("Estructura OWASP válida. La seguridad de la aplicación requiere el modo completo.")
        return 0
    failed = False
    for check in checks:
        print(f"Ejecutando {check['kind']}...", flush=True)
        try:
            # Inherit output so CI retains the real tool evidence. Never invoke a shell.
            result = subprocess.run(check["command"], cwd=root, timeout=check["timeout_seconds"], check=False)
            if result.returncode != 0:
                failed = True
                print(f"ERROR: {check['kind']} devolvió {result.returncode}.", file=sys.stderr)
        except (OSError, subprocess.TimeoutExpired) as exc:
            failed = True
            print(f"ERROR: {check['kind']}: {exc}", file=sys.stderr)
    if failed:
        return 1
    print("Comprobaciones configuradas superadas. Revisar alcance y evidencia antes de autorizar entrega.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
