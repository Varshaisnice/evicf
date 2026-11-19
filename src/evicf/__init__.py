"""EviCF: evidence-sufficiency reasoning for explainable network anomaly detection under incomplete logs."""


def run_case(*args, **kwargs):
    """Run one case (see docs/INTERFACE_SPEC.md). Imported lazily so `import evicf` stays light."""
    from .agents.pipeline import run_case as _run_case

    return _run_case(*args, **kwargs)


__all__ = ["run_case"]
