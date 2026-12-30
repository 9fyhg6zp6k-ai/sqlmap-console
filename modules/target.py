from modules.base import BaseModule, ModuleError


class TargetModule(BaseModule):
    name = "target"
    description = (
        "Configure what to attack: a direct TARGET URL or a captured REQUEST_FILE. "
        "Exactly one of the two should normally be set."
    )
    option_names = ["TARGET", "REQUEST_FILE"]

    def validate(self) -> list[str]:
        problems = []
        target = self.config.get("TARGET")
        req_file = self.config.get("REQUEST_FILE")
        if not target and not req_file:
            problems.append("Set either TARGET (a URL) or REQUEST_FILE (a captured request).")
        if target and req_file:
            problems.append(
                "Both TARGET and REQUEST_FILE are set. sqlmap will use REQUEST_FILE; "
                "unset the one you don't want."
            )
        return problems

    def run(self):
        problems = self.validate()
        if problems:
            raise ModuleError("; ".join(problems))
        self.output.success(
            f"Target configuration OK: "
            f"{self.config.get('REQUEST_FILE') or self.config.get('TARGET')}"
        )
