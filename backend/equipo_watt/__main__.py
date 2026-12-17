import argparse
import json

from . import __version__, monitor


def main():
    parser = argparse.ArgumentParser(description="Potencia del equipo en W y energía estimada en Wh. Una línea JSON por muestra.")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--count", type=int, default=1, help="Número de muestras (1–86400)")
    parser.add_argument("--interval", type=float, default=1, help="Pausa entre muestras en segundos (0.1–3600)")
    parser.add_argument("--fallback-watts", type=float, help="Estimación fija del usuario si no hay telemetría")
    args = parser.parse_args()
    try:
        for row in monitor(**vars(args)):
            print(json.dumps(row, allow_nan=False), flush=True)
    except ValueError as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
