from modules.base import BaseModule, ModuleError


class RequestModule(BaseModule):
    name = "request"
    description = "Configure HTTP request details: method, POST data, cookies, headers, auth, proxy."
    option_names = [
        "METHOD", "DATA", "COOKIE", "HEADERS", "USER_AGENT", "RANDOM_AGENT",
        "PROXY", "AUTH_TYPE", "AUTH_CRED",
    ]

    def validate(self) -> list[str]:
        problems = []
        v = self.config.values
        if v.get("METHOD") == "POST" and not v.get("DATA") and not v.get("REQUEST_FILE"):
            problems.append("METHOD is POST but DATA is empty (and no REQUEST_FILE is set).")
        if v.get("AUTH_TYPE") and not v.get("AUTH_CRED"):
            problems.append("AUTH_TYPE is set without AUTH_CRED.")
        if v.get("AUTH_CRED") and not v.get("AUTH_TYPE"):
            problems.append("AUTH_CRED is set without AUTH_TYPE.")
        return problems

    def run(self):
        problems = self.validate()
        if problems:
            raise ModuleError("; ".join(problems))
        self.output.success("Request configuration OK.")
