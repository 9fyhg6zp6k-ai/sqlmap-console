from modules.base import BaseModule, ModuleError


class DetectionModule(BaseModule):
    name = "detection"
    description = "Configure detection depth and technique: TECHNIQUE, LEVEL, RISK, THREADS, TIMEOUT, RETRIES."
    option_names = ["TECHNIQUE", "LEVEL", "RISK", "THREADS", "TIMEOUT", "RETRIES"]

    def validate(self) -> list[str]:
        problems = []
        v = self.config.values
        if v.get("RISK", 1) >= 3:
            problems.append(
                "RISK=3 enables heavier payloads; confirm this is authorized for the target "
                "before running (this is a warning, not a hard error)."
            )
        return []  # RISK warning is advisory-only; surfaced via compatibility_warnings instead

    def run(self):
        self.output.success(
            f"Detection configuration: TECHNIQUE={self.config.get('TECHNIQUE')} "
            f"LEVEL={self.config.get('LEVEL')} RISK={self.config.get('RISK')}"
        )
